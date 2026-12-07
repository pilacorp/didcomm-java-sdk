package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.internal.Origins;

import java.net.URI;
import java.util.List;
import java.util.function.BiPredicate;

/**
 * Which redirects a retriever follows. A redirect within the origin of the first URL requested is always
 * followed; every hop is judged against that first URL.
 */
public final class RedirectPolicy {
    private final boolean any;
    private final List<String> to;

    private RedirectPolicy(boolean any, List<String> to) {
        this.any = any;
        this.to = to;
    }

    public static RedirectPolicy sameOrigin() {
        return new RedirectPolicy(false, null);
    }

    /** Also the listed origins, written as in a trust list. */
    public static RedirectPolicy to(String... origins) {
        return new RedirectPolicy(false, List.of(origins));
    }

    public static RedirectPolicy any() {
        return new RedirectPolicy(true, null);
    }

    /** @throws IllegalArgumentException on an empty list or a bad entry */
    public BiPredicate<URI, URI> rule() {
        if (any) {
            return (start, target) -> true;
        }
        if (to != null && to.isEmpty()) {
            throw new IllegalArgumentException("redirects: to() with no origin; use sameOrigin()");
        }
        Origins extra = to == null ? null : Origins.of(to, "RedirectPolicy.to", "use RedirectPolicy.any()");
        return (start, target) -> Origins.sameOrigin(start, target) || extra != null && extra.covers(target);
    }
}
