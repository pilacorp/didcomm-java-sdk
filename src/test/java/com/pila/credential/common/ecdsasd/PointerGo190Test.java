package com.pila.credential.common.ecdsasd;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Go #190 (6e9fde1): leading slash, every pointer checked, holes versus nulls. */
class PointerGo190Test {
    static Map<String, Object> doc() {
        Map<String, Object> a0 = new LinkedHashMap<>();
        a0.put("y", "Y0");
        a0.put("secret", "s0");
        Map<String, Object> a1 = new LinkedHashMap<>();
        a1.put("x", "X1");
        a1.put("secret", "s1");
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("a", new ArrayList<>(List.of(a0, a1)));
        d.put("n", new ArrayList<>(Arrays.asList(null, "v")));
        d.put("credentialSubject", new LinkedHashMap<>(Map.of("name", "x")));
        return d;
    }

    @Test
    void refusesAPointerWithoutALeadingSlash() {
        var e = assertThrows(Exception.class, () -> Pointer.checkPointers(doc(), List.of("credentialSubject")));
        assertTrue(e.getMessage().contains("must start with /"));
        assertThrows(Exception.class, () -> Pointer.checkPointers(doc(), List.of("x/validFrom")));
        assertDoesNotThrow(() -> Pointer.checkPointers(doc(), List.of("", "/credentialSubject/name")));
    }

    @Test
    void rootPointerStillChecksTheOthers() {
        for (List<String> ptrs : List.of(List.of("", "/missing"), List.of("/missing", ""))) {
            var e = assertThrows(Exception.class, () -> Pointer.checkPointers(doc(), ptrs));
            assertTrue(e.getMessage().contains("does not match document"), ptrs.toString());
        }
    }

    @Test
    void aLaterPointerFillsAHoleAnEarlierOneLeft() throws Exception {
        List<Object> want = List.of(Map.of("y", "Y0"), Map.of("x", "X1"));
        for (List<String> ptrs : List.of(List.of("/a/0/y", "/a/1/x"), List.of("/a/1/x", "/a/0/y"))) {
            assertEquals(want, Pointer.selectJsonLd(doc(), ptrs).get("a"), ptrs.toString());
        }
    }

    @Test
    void nullItemsCopiedFromTheDocumentSurviveDensifying() throws Exception {
        assertEquals(Arrays.asList((Object) null), Pointer.selectJsonLd(doc(), List.of("/n/0")).get("n"));
        assertEquals(Arrays.asList(null, "v"), Pointer.selectJsonLd(doc(), List.of("/n")).get("n"));
    }
}
