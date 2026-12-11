package com.pila.credential.common.util;

import com.pila.credential.common.processor.RemoteContextLoader;
import com.pila.credential.common.util.BoundedHttp.Failure;
import com.pila.credential.common.util.BoundedHttp.Kind;
import com.pila.credential.common.util.BoundedHttp.Reply;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * One HTTP/1.1 GET that connects to an address it has checked itself, closing the DNS-rebinding window of
 * {@code java.net.http.HttpClient} (which resolves again on connect). Go checks the dialed address in
 * {@code Dialer.Control}; this does the same: it resolves the host once, dials the allowed addresses in turn
 * (refusing only when no resolved address is globally reachable), and connects to that very {@link InetAddress}.
 * For https the TLS socket is layered over it with the real host name, so SNI and certificate host-name checks
 * are unchanged. No proxy is used. The deadline covers connect, handshake, headers and the body; the caller
 * closes the reply.
 */
public final class PinnedHttp {
    private static final int MAX_HEAD_BYTES = 64 * 1024;
    private static final ScheduledExecutorService WATCHDOG = BoundedHttp.watchdog("pinned-http-watchdog");

    private PinnedHttp() {
    }

    public static Reply open(URI uri, Map<String, String> headers, long deadline) throws IOException {
        return open(uri, headers, deadline, RemoteContextLoader::isPublic);
    }

    /** Same as {@link #open}, without the public-address filter (for callers whose default client allows private hosts). */
    public static Reply openUnchecked(URI uri, Map<String, String> headers, long deadline) throws IOException {
        return open(uri, headers, deadline, a -> true);
    }

    /** @param allowed decides which resolved addresses may be dialed (tests allow loopback). */
    static Reply open(URI uri, Map<String, String> headers, long deadline,
            java.util.function.Predicate<InetAddress> allowed) throws IOException {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        boolean tls = scheme.equals("https");
        String host = uri.getHost();
        int explicitPort = uri.getPort();
        if (host == null && uri.getRawAuthority() != null) { // java.net.URI leaves the host null for a name with "_"
            String a = uri.getRawAuthority();
            a = a.substring(a.lastIndexOf('@') + 1);
            int colon = a.lastIndexOf(':');
            if (colon >= 0 && a.substring(colon + 1).matches("[0-9]{1,5}")) {
                explicitPort = Integer.parseInt(a.substring(colon + 1));
                a = a.substring(0, colon);
            }
            host = a.isEmpty() ? null : a;
        }
        if ((!tls && !scheme.equals("http")) || host == null) {
            throw new IOException("not an http(s) URL");
        }
        String hostHeader = host + (explicitPort >= 0 ? ":" + explicitPort : "");
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        int port = explicitPort >= 0 ? explicitPort : tls ? 443 : 80;
        // Go's dialer refuses a non-public address per attempt (Dialer.Control) and goes on to the next one
        List<InetAddress> addrs = new ArrayList<>();
        for (InetAddress a : resolve(host, deadline)) {
            if (allowed.test(a)) addrs.add(a);
        }
        if (addrs.isEmpty()) throw new Failure(Kind.ADDRESS_BLOCKED, "address is not globally reachable");
        Socket sock = connect(addrs, port, deadline);
        ScheduledFuture<?> stop = WATCHDOG.schedule(() -> closeQuietly(sock), Math.max(0, deadline - System.nanoTime()),
                TimeUnit.NANOSECONDS);
        try {
            Socket io = sock;
            if (tls) {
                SSLSocket ss = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(sock, host, port, true);
                SSLParameters p = ss.getSSLParameters();
                p.setEndpointIdentificationAlgorithm("HTTPS");
                ss.setSSLParameters(p);
                ss.startHandshake();
                io = ss;
            }
            URI ascii = URI.create(uri.toASCIIString()); // non-ASCII path/query goes out as %XX (UTF-8), like Go
            String path = (ascii.getRawPath() == null || ascii.getRawPath().isEmpty() ? "/" : ascii.getRawPath())
                    + (ascii.getRawQuery() == null ? "" : "?" + ascii.getRawQuery());
            StringBuilder req = new StringBuilder("GET ").append(path).append(" HTTP/1.1\r\nHost: ").append(hostHeader)
                    .append("\r\nConnection: close\r\n");
            headers.forEach((k, v) -> req.append(k).append(": ").append(v.replaceAll("[\\r\\n]", " ")).append("\r\n"));
            io.getOutputStream().write(req.append("\r\n").toString().getBytes(StandardCharsets.US_ASCII));
            io.getOutputStream().flush();
            InputStream in = new java.io.BufferedInputStream(io.getInputStream());
            int[] budget = {0};
            int status;
            Map<String, List<String>> h;
            do { // an interim 1xx (100 Continue, 103 Early Hints) is skipped; the final head follows
                String statusLine = readLine(in, budget);
                String[] sl = statusLine.split(" ", 3);
                if (sl.length < 2 || !sl[0].startsWith("HTTP/1.") || !sl[1].matches("\\d{3}")) {
                    throw new IOException("malformed response");
                }
                status = Integer.parseInt(sl[1]);
                h = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                for (String line; !(line = readLine(in, budget)).isEmpty(); ) {
                    int c = line.indexOf(':');
                    if (c <= 0) throw new IOException("malformed response header");
                    h.computeIfAbsent(line.substring(0, c).trim().toLowerCase(Locale.ROOT), k -> new ArrayList<>())
                            .add(line.substring(c + 1).trim());
                }
            } while (status / 100 == 1 && status != 101);
            HttpHeaders hh = HttpHeaders.of(h, (k, v) -> true);
            InputStream body = body(in, status, hh);
            return new Reply(status, hh, new FilterInputStream(body) {
                @Override
                public void close() throws IOException {
                    stop.cancel(false);
                    closeQuietly(sock);
                }
            });
        } catch (IOException | RuntimeException e) {
            stop.cancel(false);
            closeQuietly(sock);
            if (System.nanoTime() - deadline >= 0) throw new Failure(Kind.TIMEOUT, "request timed out");
            throw e;
        }
    }

    /** DNS under the same deadline (Go's DialContext bounds it too). */
    private static InetAddress[] resolve(String host, long deadline) throws IOException {
        java.util.concurrent.CompletableFuture<InetAddress[]> f = java.util.concurrent.CompletableFuture.supplyAsync(() -> {
            try {
                return InetAddress.getAllByName(host);
            } catch (IOException e) {
                throw new java.util.concurrent.CompletionException(e);
            }
        });
        try {
            return f.get(Math.max(1, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } catch (java.util.concurrent.TimeoutException e) {
            f.cancel(true);
            throw new Failure(Kind.TIMEOUT, "request timed out");
        } catch (java.util.concurrent.ExecutionException e) {
            throw e.getCause() instanceof IOException io ? io : new IOException(e.getCause());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted", e);
        }
    }

    private static Socket connect(List<InetAddress> addrs, int port, long deadline) throws IOException {
        IOException last = null;
        for (InetAddress a : addrs) {
            long leftMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (leftMs <= 0) throw new Failure(Kind.TIMEOUT, "request timed out");
            Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(a, port), (int) Math.min(leftMs, Integer.MAX_VALUE));
                return s;
            } catch (java.net.SocketTimeoutException e) {
                closeQuietly(s);
                throw new Failure(Kind.TIMEOUT, "request timed out");
            } catch (IOException e) {
                closeQuietly(s);
                last = e;
            }
        }
        throw last != null ? last : new IOException("no address");
    }

    private static InputStream body(InputStream in, int status, HttpHeaders h) throws IOException {
        if (status / 100 == 1 || status == 204 || status == 304) return InputStream.nullInputStream();
        if (h.firstValue("transfer-encoding").map(v -> v.toLowerCase(Locale.ROOT).contains("chunked")).orElse(false)) {
            return new Chunked(in);
        }
        List<String> lens = h.allValues("content-length");
        if (lens.isEmpty()) return in; // Connection: close, read to EOF
        // Go: several Content-Length headers must agree, and the value is plain digits ("5, 6" and "+2" are refused)
        if (lens.stream().map(String::strip).distinct().count() != 1 || !lens.get(0).strip().matches("[0-9]{1,18}")) {
            throw new IOException("bad Content-Length");
        }
        return new Limited(in, Long.parseLong(lens.get(0).strip()));
    }

    private static String readLine(InputStream in, int[] budget) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int c; (c = in.read()) != '\n'; ) {
            if (c < 0) throw new EOFException("connection closed in the response head");
            if (++budget[0] > MAX_HEAD_BYTES) throw new IOException("response head too large");
            b.write(c);
        }
        String s = b.toString(StandardCharsets.ISO_8859_1); // HTTP/1.1: one char per byte; Go passes bytes through
        return s.endsWith("\r") ? s.substring(0, s.length() - 1) : s;
    }

    private static void closeQuietly(Socket s) {
        try {
            s.close();
        } catch (IOException ignored) {
            // closing is how a stalled read is interrupted
        }
    }

    private static final class Limited extends InputStream {
        private final InputStream in;
        private long left;

        Limited(InputStream in, long n) {
            this.in = in;
            this.left = n;
        }

        @Override
        public int read() throws IOException {
            if (left <= 0) return -1;
            int c = in.read();
            if (c < 0) throw new EOFException("body shorter than Content-Length");
            left--;
            return c;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (left <= 0) return -1;
            int n = in.read(b, off, (int) Math.min(len, left));
            if (n < 0) throw new EOFException("body shorter than Content-Length");
            left -= n;
            return n;
        }
    }

    private static final class Chunked extends InputStream {
        private static final int MAX_CHUNK_LINE = 4096;
        private final InputStream in;
        private long left; // unsigned 64-bit chunk length
        private boolean checkEnd;
        private boolean done;
        private long excess;

        Chunked(InputStream in) {
            this.in = in;
        }

        private String readChunkLine() throws IOException {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            for (int c; (c = in.read()) != '\n'; ) {
                if (c < 0) throw new EOFException("unexpected EOF in chunked line");
                if (c == '\r') {
                    int next = in.read();
                    if (next < 0) throw new EOFException("unexpected EOF in chunked line");
                    if (next != '\n') throw new IOException("invalid CR in chunked line");
                    if (b.size() >= MAX_CHUNK_LINE) throw new IOException("chunked header line too long");
                    return b.toString(StandardCharsets.ISO_8859_1);
                }
                if (b.size() >= MAX_CHUNK_LINE) throw new IOException("chunked header line too long");
                b.write(c);
            }
            throw new IOException("chunked line ends with bare LF");
        }

        private void readChunkFooter() throws IOException {
            int cr = in.read();
            int lf = cr < 0 ? -1 : in.read();
            if (cr < 0 || lf < 0) throw new EOFException("unexpected EOF in chunked footer");
            if (cr != '\r' || lf != '\n') throw new IOException("malformed chunked encoding");
        }

        private boolean next() throws IOException {
            if (done) return false;
            if (left == 0) {
                if (checkEnd) {
                    readChunkFooter();
                    checkEnd = false;
                }
                String line = readChunkLine();
                excess += line.length() + 2L;
                int end = line.length();
                while (end > 0 && (line.charAt(end - 1) == ' ' || line.charAt(end - 1) == '\t')) end--;
                String trimmed = line.substring(0, end);
                int semi = trimmed.indexOf(';');
                String hex = semi >= 0 ? trimmed.substring(0, semi) : trimmed;
                if (!hex.matches("[0-9a-fA-F]{1,16}")) { // Go parseHexUint: 1..16 hex digits (uint64)
                    throw new IOException("malformed chunk size");
                }
                left = Long.parseUnsignedLong(hex, 16);
                long allowance = left < 0 || left > (Long.MAX_VALUE - 16) / 2 ? Long.MAX_VALUE : 16 + 2 * left;
                excess = Math.max(0L, excess - allowance);
                if (excess > 16 * 1024) throw new IOException("chunked encoding contains too much non-data");
                if (left == 0) {
                    done = true;
                    return false;
                }
            }
            return true;
        }

        @Override
        public int read() throws IOException {
            if (!next()) return -1;
            int c = in.read();
            if (c < 0) throw new EOFException("truncated chunk");
            left--;
            if (left == 0) checkEnd = true;
            return c;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (!next()) return -1;
            int max = Long.compareUnsigned(left, len) < 0 ? (int) left : len;
            int n = in.read(b, off, max);
            if (n < 0) throw new EOFException("truncated chunk");
            left -= n;
            if (left == 0) checkEnd = true;
            return n;
        }
    }
}
