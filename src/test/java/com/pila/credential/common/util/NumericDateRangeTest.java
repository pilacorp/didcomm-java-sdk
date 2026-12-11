package com.pila.credential.common.util;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.pila.credential.jose.JoseException;
import com.pila.credential.jose.Jwt;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Map;

/** Go's NumericDate reaches +-9.2e18 s (jwt.go minUnix/maxUnix); an Instant holds +-3.2e16 s, so the ends clamp. */
class NumericDateRangeTest {
    @Test
    void joseNumericDateAcceptsGosRange() throws Exception {
        assertEquals(Instant.MAX, Jwt.numericDate(1e17));
        assertEquals(Instant.MIN, Jwt.numericDate(-1e17));
        assertEquals(Instant.ofEpochSecond(1_000_000_000L), Jwt.numericDate(1_000_000_000L));
        assertThrows(JoseException.class, () -> Jwt.numericDate(9.3e18));
        assertThrows(JoseException.class, () -> Jwt.numericDate(-9.3e18));
        assertThrows(JoseException.class, () -> Jwt.numericDate(new BigInteger("18446744073709551617")));
        // far past still means expired, far future still not yet valid
        assertThrows(JoseException.class, () -> Jwt.checkExpNbf(Map.of("exp", -1e17), Instant.now(), java.time.Duration.ZERO));
        assertDoesNotThrow(() -> Jwt.checkExpNbf(Map.of("exp", 1e17), Instant.now(), java.time.Duration.ZERO));
        assertThrows(JoseException.class, () -> Jwt.checkExpNbf(Map.of("nbf", 1e17), Instant.now(), java.time.Duration.ZERO));
    }

    @Test
    void jwtTimeClaimsFollowGoNumericClaim() throws Exception {
        assertDoesNotThrow(() -> Vcdm.checkTimeClaims(Map.of("exp", 1e17), 0)); // time.Unix holds it, Instant did not
        assertDoesNotThrow(() -> Vcdm.checkTimeClaims(Map.of("exp", new BigInteger("100000000000000000")), 0));
        assertThrows(Exception.class, () -> Vcdm.checkTimeClaims(Map.of("nbf", 1e17), 0));
        // 2^64+1 wrapped to 1 (1970) through longValue(); Go's int64(float64) refuses it
        for (String name : new String[] {"nbf", "exp"}) {
            Exception e = assertThrows(Exception.class,
                    () -> Vcdm.checkTimeClaims(Map.of(name, new BigInteger("18446744073709551617")), 0));
            assertEquals("invalid " + name + " value: 18446744073709551617", e.getMessage());
        }
        assertThrows(Exception.class, () -> Vcdm.numericClaim(Map.of("iat", 1e19), "iat"));
        assertEquals(5L, Vcdm.numericClaim(Map.of("iat", 5), "iat"));
        assertEquals(Instant.MAX.getEpochSecond(), Vcdm.instantOf(Long.MAX_VALUE - 62135596800L).getEpochSecond());
        // Above maxUnix = MaxInt64 - 62135596800, Go's time.Unix wraps past MaxInt64 to the negative side: exp is expired, nbf is ok
        assertEquals(Instant.MIN.getEpochSecond(), Vcdm.instantOf(Long.MAX_VALUE).getEpochSecond());
        assertThrows(Exception.class, () -> Vcdm.checkTimeClaims(Map.of("exp", 9223372036854774000.0), 0));
        assertDoesNotThrow(() -> Vcdm.checkTimeClaims(Map.of("nbf", 9223372036854774000.0), 0));
    }
}
