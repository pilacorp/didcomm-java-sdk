package com.pila.credential.common.credentialstatus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

/**
 * The response is decoded like Go's json.Unmarshal into model.go's structs (probe-verified expectations): keys match
 * exactly, else case-folded (s/K fold too), the last match wins, null leaves a value unchanged, and a member of the
 * wrong type fails the check. Index 0 of the list below is set (revoked).
 */
class CredentialStatusDecodeTest {
    private static final String LIST = "H4sIAAAAAAAA_2NkQAUAxNrTQhAAAAA"; // gzip of 16 bytes, bit 0 set

    private static boolean check(String json) throws Exception {
        return CredentialStatus.fetchAndCheckRevocation("u", 0, u -> json.getBytes(StandardCharsets.UTF_8));
    }

    private static String resp(String subjectMembers) {
        return "{\"data\":{\"credentialSubject\":{" + subjectMembers + "}}}";
    }

    @Test
    void keysMatchLikeGoStructs() throws Exception {
        String list = "\"encodedList\":\"" + LIST + "\"";
        assertEquals(true, check(resp("\"statusPurpose\":\"revocation\"," + list)));
        assertEquals(true, check(resp("\"StatusPurpose\":\"revocation\"," + list)));
        assertEquals(true, check(resp("\"ſtatusPurpose\":\"revocation\"," + list)));
        assertEquals(true, check(resp("\"statusPurpose\":\"revocation\",\"EncodedList\":\"" + LIST + "\"")));
        assertEquals(true, check("{\"Data\":{\"CredentialSubject\":{\"statusPurpose\":\"revocation\"," + list + "}}}"));
        // last match wins, in document order, whatever the spelling
        assertEquals(false, check(resp("\"statusPurpose\":\"revocation\",\"StatusPurpose\":\"suspension\"," + list)));
        assertEquals(true, check(resp("\"StatusPurpose\":\"suspension\",\"statusPurpose\":\"revocation\"," + list)));
        assertEquals(true, check(resp("\"statusPurpose\":\"revocation\",\"StatusPurpose\":\"x\",\"statusPurpose\":\"revocation\"," + list)));
        // null leaves the member as it was; an unrelated key never matches
        assertEquals(true, check(resp("\"statusPurpose\":\"revocation\",\"statusPurpose\":null," + list)));
        // a repeated object member merges into the first (Go decodes into the same struct)
        assertEquals(true, check("{\"data\":{\"credentialSubject\":{\"statusPurpose\":\"revocation\"}},\"data\":{\"credentialSubject\":{" + list + "}}}"));
        assertEquals(false, check(resp("\"status_purpose\":\"revocation\"," + list)));
    }

    @Test
    void memberTypesAreChecked() throws Exception {
        String ok = "\"statusPurpose\":\"revocation\",\"encodedList\":\"" + LIST + "\"";
        for (String bad : new String[] {
                "{\"data\":{\"issuer\":{},\"credentialSubject\":{" + ok + "}}}",
                "{\"data\":{\"@context\":\"x\",\"credentialSubject\":{" + ok + "}}}",
                "{\"data\":{\"type\":\"VerifiableCredential\",\"credentialSubject\":{" + ok + "}}}",
                "{\"data\":{\"proof\":[],\"credentialSubject\":{" + ok + "}}}",
                "{\"data\":{\"validUntil\":5,\"credentialSubject\":{" + ok + "}}}",
                "{\"data\":{\"@context\":[1],\"credentialSubject\":{" + ok + "}}}",
                "{\"data\":[]}", "[]", "\"x\"", "5", "", "{} {}",
                resp("\"statusPurpose\":5"), resp("\"id\":[]")}) {
            assertThrows(Exception.class, () -> check(bad), bad);
        }
        assertEquals(true, check("{\"data\":{\"@context\":[null,\"a\"],\"proof\":null,\"validUntil\":null,\"credentialSubject\":{" + ok + "}}}"));
        assertEquals(false, check("null"));
        assertEquals(false, check("{}"));
    }
}
