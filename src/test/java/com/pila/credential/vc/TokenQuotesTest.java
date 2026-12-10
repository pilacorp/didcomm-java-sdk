package com.pila.credential.vc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.pila.credential.vp.JWTPresentation;
import org.junit.jupiter.api.Test;

/**
 * Go strips every quote at both ends first, and only then (in the parsers that call TrimSpace) Unicode white
 * space: strings.TrimSpace(strings.Trim(raw, "\"")). White space outside the quotes therefore keeps the quotes.
 */
class TokenQuotesTest {
    private static final String JWT = "e30.e30.c2ln";

    @Test
    void isJwtCredentialTrimsQuotesOnly() {
        assertTrue(CredentialParser.isJWTCredential("\"" + JWT));
        assertTrue(CredentialParser.isJWTCredential("\"\"" + JWT + "\"\"\""));
        assertTrue(CredentialParser.isJWTCredential("\"" + JWT + "\""));
        assertFalse(CredentialParser.isJWTCredential(" " + JWT)); // no TrimSpace here
        assertFalse(CredentialParser.isJWTCredential("\" " + JWT + "\""));
    }

    @Test
    void parsersStripAllQuotesThenSpace() {
        String lone = "\"" + JWT; // only a leading quote: the shape is a JWT, so parsing goes on to the payload
        assertNotEquals("invalid JWT format", assertThrows(Exception.class, () -> JWTCredential.parseJWTCredential(lone)).getMessage());
        assertNotEquals("invalid JWT format", assertThrows(Exception.class, () -> JWTCredential.parseJWTCredential("\"\"" + JWT + "\"")).getMessage());
        assertNotEquals("invalid JWT format", assertThrows(Exception.class, () -> JWTCredential.parseJWTCredential(" \"" + JWT + "\" ".replace(" ", ""))).getMessage());
        // the presentation parser that only trims quotes
        assertNotEquals("invalid JWT format", assertThrows(Exception.class, () -> JWTPresentation.parse("\"" + JWT)).getMessage());
        assertEquals("invalid JWT format", assertThrows(Exception.class, () -> JWTPresentation.parse(" " + JWT)).getMessage());
    }
}
