package com.pila.credential.digitalcredential;

import com.pila.credential.digitalcredential.statuslist.StatusChecker;
import com.pila.credential.digitalcredential.typemeta.TypeResolver;
import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jws;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The verifier's policy. Set each option at most once; a repeated or bad option makes {@link SdJwtVc#verify}
 * throw {@link PolicyException} before it reads the token. Defaults: ES256 and ES256K, Key Binding required when
 * the credential has cnf, clock skew 60 s, KB max age 5 min, accepted status {0}.
 */
public final class VerifyOptions {
    public enum KeyBindingMode { IF_CNF, REQUIRED, NOT_REQUIRED }

    List<String> algs = List.of(Jws.ES256, Jws.ES256K);
    KeyBindingMode keyBinding = KeyBindingMode.IF_CNF;
    boolean ignoreUncheckedKb;
    String audience;
    String nonce;
    String credentialAudience;
    Duration maxKbAge = Duration.ofMinutes(5);
    Duration skew = Duration.ofMinutes(1);
    StatusChecker status;
    boolean skipStatus;
    Set<Integer> acceptedStatus = Set.of(0);
    List<String> acceptedIssuers;
    List<String> acceptedVcts;
    boolean extendedVct;
    TypeResolver types;
    boolean typesOptional;
    boolean allDisclosures;
    Instant now;

    private final Set<String> seen = new HashSet<>();
    private PolicyException fault;

    private VerifyOptions() {
    }

    public static VerifyOptions create() {
        return new VerifyOptions();
    }

    private VerifyOptions set(String name, boolean ok, String why, Runnable apply) {
        PolicyException e = !seen.add(name) ? new PolicyException(name + " is set more than once")
                : !ok ? new PolicyException(name + " " + why) : null;
        if (e == null) {
            apply.run();
        } else if (fault == null) {
            fault = e;
        }
        return this;
    }

    /** For the Issuer-signed JWT and the KB-JWT (not status tokens). */
    public VerifyOptions allowedAlgs(String... values) {
        if (values != null) {
            for (String a : values) {
                if (!Jws.ES256.equals(a) && !Jws.ES256K.equals(a) && fault == null) {
                    fault = new PolicyException("allowedAlgs: this SDK verifies ES256 and ES256K",
                            new JoseException(JoseException.Code.UNSUPPORTED_ALG, "unsupported alg"));
                }
            }
        }
        return set("allowedAlgs", values != null && values.length > 0, "needs at least one alg",
                () -> algs = Arrays.asList(values.clone()));
    }

    public VerifyOptions keyBinding(KeyBindingMode mode) {
        return set("keyBinding", mode != null, "needs a mode", () -> keyBinding = mode);
    }

    public VerifyOptions ignoreUncheckedKbJwt() {
        return set("ignoreUncheckedKbJwt", true, "", () -> ignoreUncheckedKb = true);
    }

    public VerifyOptions audience(String value) {
        return set("audience", true, "", () -> audience = value);
    }

    public VerifyOptions nonce(String value) {
        return set("nonce", true, "", () -> nonce = value);
    }

    public VerifyOptions credentialAudience(String value) {
        return set("credentialAudience", true, "", () -> credentialAudience = value);
    }

    public VerifyOptions maxKbAge(Duration value) {
        return set("maxKbAge", value != null && !value.isNegative() && !value.isZero(), "must be positive",
                () -> maxKbAge = value);
    }

    /** Zero allows no skew. */
    public VerifyOptions clockSkew(Duration value) {
        return set("clockSkew", value != null && !value.isNegative(), "must not be negative", () -> skew = value);
    }

    public VerifyOptions status(StatusChecker checker) {
        return set("status", checker != null, "needs a checker", () -> status = checker);
    }

    public VerifyOptions withoutStatusCheck() {
        return set("withoutStatusCheck", true, "", () -> skipStatus = true);
    }

    public VerifyOptions acceptedStatus(int... values) {
        return set("acceptedStatus", values != null && values.length > 0
                && Arrays.stream(values).allMatch(v -> v >= 0 && v <= 255), "needs values from 0 to 255",
                () -> acceptedStatus = Set.copyOf(Arrays.stream(values).boxed().toList()));
    }

    /** Compared with iss byte for byte. */
    public VerifyOptions acceptedIssuers(String... values) {
        return set("acceptedIssuers", nonEmpty(values), "needs issuers, none empty",
                () -> acceptedIssuers = List.of(values));
    }

    /** Matched against vct and aka_vcts. */
    public VerifyOptions acceptedVcts(String... values) {
        return set("acceptedVcts", nonEmpty(values), "needs types, none empty", () -> acceptedVcts = List.of(values));
    }

    /** Also match the types the Type Metadata extends. */
    public VerifyOptions extendedVctMatch() {
        return set("extendedVctMatch", true, "", () -> extendedVct = true);
    }

    public VerifyOptions typeMetadata(TypeResolver resolver) {
        return set("typeMetadata", resolver != null, "needs a resolver", () -> types = resolver);
    }

    /** Like {@link #typeMetadata}, but retrieval and document problems only skip it. */
    public VerifyOptions optionalTypeMetadata(TypeResolver resolver) {
        return set("optionalTypeMetadata", resolver != null, "needs a resolver", () -> {
            types = resolver;
            typesOptional = true;
        });
    }

    /** Holder mode for the claim metadata check. */
    public VerifyOptions allDisclosures() {
        return set("allDisclosures", true, "", () -> allDisclosures = true);
    }

    /** The time of the check; not passed to the status checker. */
    public VerifyOptions now(Instant value) {
        return set("now", value != null, "needs a time", () -> now = value);
    }

    private static boolean nonEmpty(String[] values) {
        return values != null && values.length > 0
                && Arrays.stream(values).allMatch(v -> v != null && !v.isEmpty());
    }

    void check() {
        if (fault != null) {
            throw fault;
        }
        if (seen.contains("status") && seen.contains("withoutStatusCheck")) {
            throw new PolicyException("status and withoutStatusCheck are both set");
        }
        boolean typeOption = seen.contains("typeMetadata") || seen.contains("optionalTypeMetadata");
        if (seen.contains("typeMetadata") && seen.contains("optionalTypeMetadata")) {
            throw new PolicyException("typeMetadata and optionalTypeMetadata are both set");
        }
        if (allDisclosures && !typeOption) {
            throw new PolicyException("allDisclosures needs typeMetadata or optionalTypeMetadata");
        }
        if (extendedVct && (acceptedVcts == null || !typeOption)) {
            throw new PolicyException("extendedVctMatch needs acceptedVcts and a Type Metadata option");
        }
        if (keyBinding == KeyBindingMode.REQUIRED && (empty(audience) || empty(nonce))) {
            throw new PolicyException("KeyBindingMode.REQUIRED needs audience and nonce");
        }
    }

    static boolean empty(String s) {
        return s == null || s.isEmpty();
    }
}
