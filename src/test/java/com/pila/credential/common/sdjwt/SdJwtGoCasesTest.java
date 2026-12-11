package com.pila.credential.common.sdjwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** SD-JWT issuance, parsing and reconstruction; accept/refuse and reasons checked against go-credential-sdk v1.14.1. */
class SdJwtGoCasesTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(String s) throws Exception {
        return MAPPER.readValue(s.replace('\'', '"'), LinkedHashMap.class);
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String disc(String arrayJson) {
        return b64(arrayJson.replace('\'', '"'));
    }

    private static String hash(String d) throws Exception {
        return SDJWT.hashDisclosure("sha-256", d);
    }

    private static final String DOC = "{'name':'x','tags':['a','b'],'addresses':[{'city':'c','zip':'z'}],"
            + "'obj':{'k':1},'emails':['e1','e2']}";

    private static BuildDisclosuresInput input(String... paths) throws Exception {
        BuildDisclosuresInput in = new BuildDisclosuresInput();
        in.vc = json(DOC);
        in.selectivePaths = List.of(paths);
        return in;
    }

    private static SDJWTResult build(String... paths) throws Exception {
        return SDJWTDisclosure.buildDisclosures(input(paths));
    }

    private static BuildDisclosuresInput.DecoyConfig decoy(String path, int count) {
        BuildDisclosuresInput.DecoyConfig d = new BuildDisclosuresInput.DecoyConfig();
        d.path = path;
        d.count = count;
        return d;
    }

    private static List<?> decode(String d) throws Exception {
        return MAPPER.readValue(Base64.getUrlDecoder().decode(d), List.class);
    }

    private static void refused(String reason, org.junit.jupiter.api.function.Executable e) {
        Exception x = assertThrows(Exception.class, e);
        assertTrue(x.getMessage().contains(reason), x.getMessage());
    }

    private static Object at(Object node, Object... steps) {
        for (Object s : steps) {
            node = s instanceof Integer i ? ((List<?>) node).get(i) : ((Map<?, ?>) node).get(s);
        }
        return node;
    }

    @Test
    void issuance() throws Exception {
        // CM-002
        SDJWTResult r = build("tags[1]");
        List<?> d = decode(r.disclosures.get(0));
        assertEquals(2, d.size());
        assertEquals("b", d.get(1));
        assertEquals(List.of("a", Map.of("...", hash(r.disclosures.get(0)))), r.processedVC.get("tags"));
        // CM-003
        r = build("addresses[0].city");
        assertEquals(List.of(hash(r.disclosures.get(0))), at(r.processedVC, "addresses", 0, "_sd"));
        assertFalse(r.processedVC.containsKey("_sd"));
        assertFalse(((Map<?, ?>) at(r.processedVC, "addresses", 0)).containsKey("city"));
        // CM-004
        r = build("tags");
        assertEquals(1, r.disclosures.size());
        assertEquals(List.of("tags", List.of("a", "b")), decode(r.disclosures.get(0)).subList(1, 3));
        assertFalse(r.processedVC.containsKey("tags"));
        // CM-005
        for (String[] paths : new String[][] {{"obj.k", "obj"}, {"tags[0]", "tags"}}) {
            r = build(paths);
            assertEquals(2, r.disclosures.size());
            assertEquals(json(DOC), SDJWTReconstruct.reconstruct(r.processedVC, r.disclosures, true));
        }
        // CM-006, CM-007
        refused("not found", () -> build("obj", "obj.k"));
        refused("not found", () -> build("tags", "tags[0]"));
        refused("not found", () -> build("nope"));
        refused("not found", () -> build("nope[0]"));
        // CM-008: Go's strings.TrimSpace is Unicode-aware and leaves other control characters alone
        for (String blank : List.of("", "  ", " ", " \u0085")) {
            refused("empty path", () -> build(blank));
        }
        assertEquals(1, build(" name ").disclosures.size()); // CM-012
        assertEquals(1, build("obj. .k").disclosures.size());
        refused("not found", () -> build("\u0001name"));
        // CM-010
        for (String path : List.of("tags[2]", "tags[-1]", "tags[9999999999]")) {
            refused("out of range", () -> build(path));
        }
        // CM-011
        refused("expects array", () -> build("name[0]"));
        refused("expects object", () -> build("name.k"));
        refused("expects object", () -> build("tags.k"));
        // CM-013
        r = build();
        assertEquals(json(DOC), r.processedVC);
        assertTrue(r.disclosures.isEmpty());
        // CM-014, CM-180: nested maps and arrays of the input stay untouched
        BuildDisclosuresInput in = input("addresses[0].city", "tags[0]", "obj.k");
        in.decoys = List.of(decoy("emails", 2), decoy("obj", 1));
        SDJWTDisclosure.buildDisclosures(in);
        assertEquals(json(DOC), in.vc);
        // CM-016
        BuildDisclosuresInput bad = input("name");
        bad.hashAlgorithm = "sha-1";
        refused("unsupported hash algorithm", () -> SDJWTDisclosure.buildDisclosures(bad));
        // CM-017
        r = build("name");
        byte[] sum = MessageDigest.getInstance("SHA-256")
                .digest(r.disclosures.get(0).getBytes(StandardCharsets.US_ASCII));
        assertEquals(List.of(Base64.getUrlEncoder().withoutPadding().encodeToString(sum)), r.processedVC.get("_sd"));
        // CM-018
        String salt = (String) decode(r.disclosures.get(0)).get(0);
        assertEquals(22, salt.length());
        assertEquals(16, Base64.getUrlDecoder().decode(salt).length);
        assertNotEquals(salt, decode(build("name").disclosures.get(0)).get(0));
    }

    private static SDJWTResult decoys(BuildDisclosuresInput.DecoyConfig... c) throws Exception {
        BuildDisclosuresInput in = input();
        in.decoys = List.of(c);
        return SDJWTDisclosure.buildDisclosures(in);
    }

    @Test
    void decoyDigests() throws Exception {
        // CM-020, CM-025
        SDJWTResult r = decoys(decoy("", 3));
        assertEquals(3, ((List<?>) r.processedVC.get("_sd")).size());
        assertEquals("sha-256", r.processedVC.get("_sd_alg"));
        assertTrue(r.disclosures.isEmpty());
        // CM-021
        BuildDisclosuresInput in = input("obj.k");
        in.decoys = List.of(decoy("obj", 2));
        r = SDJWTDisclosure.buildDisclosures(in);
        List<?> sd = (List<?>) at(r.processedVC, "obj", "_sd");
        assertEquals(3, sd.size());
        assertTrue(sd.contains(hash(r.disclosures.get(0))));
        // CM-022, CM-023, CM-024
        r = decoys(decoy("tags", 2), decoy("emails[0]", 1), decoy("obj", 1));
        List<?> tags = (List<?>) r.processedVC.get("tags");
        assertEquals(List.of("a", "b"), tags.subList(0, 2));
        assertEquals(4, tags.size());
        assertTrue(((Map<?, ?>) tags.get(3)).containsKey("..."));
        List<?> emails = (List<?>) r.processedVC.get("emails");
        assertEquals(List.of("e1", "e2"), emails.subList(0, 2));
        assertEquals(3, emails.size());
        assertTrue(((Map<?, ?>) emails.get(2)).containsKey("..."));
        assertEquals(1, ((List<?>) at(r.processedVC, "obj", "_sd")).size());
    }

    @Test
    void detectAndParse() throws Exception {
        String d = disc("['s','v']");
        // CM-028: verdicts from Go IsSDJWT (quotes are stripped first, then Unicode white space)
        for (String yes : List.of("a.b.c~D1~D2~", "\"a.b.c~", "\"\"a.b.c~\"\"", " a.b.c~", "a.b~", "a.b.~",
                "a.b ~")) {
            assertTrue(SDJWT.isSDJWT(yes), yes);
        }
        for (String no : List.of("", "a.b.c", "not-a-jwt~x~", " \"a.b.c~\" ", "\u0001a.b~")) {
            assertFalse(SDJWT.isSDJWT(no), no);
            refused("invalid SD-JWT format", () -> SDJWT.parse(no)); // CM-029
        }
        // CM-030, CM-031, CM-032
        ParsedSDJWT p = SDJWT.parse("a.b.c~" + d + "~" + disc("['s','n','v']") + "~");
        assertEquals("a.b.c", p.baseJWT);
        assertEquals(2, p.disclosures.size());
        assertEquals(List.of(d), SDJWT.parse("a.b.c~" + d).disclosures);
        assertEquals(List.of(d), SDJWT.parse("\"a.b.c~ " + d + " ~\"").disclosures);
        assertEquals(List.of(), SDJWT.parse("a.b.c~~~").disclosures);
        // CM-033
        refused("carries a key binding JWT", () -> SDJWT.parse("a.b.c~" + d + "~e.f.g"));
        refused("carries a key binding JWT", () -> SDJWT.parse("a.b.c~" + d + "~e.f."));
        refused("failed to decode disclosures", () -> SDJWT.parse("a.b.c~e.f.g"));
    }

    @Test
    void disclosureShapes() throws Exception {
        // CM-035
        DecodedDisclosure field = SDJWT.decodeDisclosures(List.of(disc("['s','n',1]"))).get(0);
        assertFalse(field.isArrayElem);
        assertEquals("n", field.fieldName);
        assertTrue(SDJWT.decodeDisclosures(List.of(disc("['s',1]"))).get(0).isArrayElem);
        assertTrue(SDJWT.decodeDisclosures(List.of(b64(" [\"s\",1] \n"))).get(0).isArrayElem);
        // CM-036, CM-053
        Map<String, String> bad = new LinkedHashMap<>();
        bad.put("***", "failed to decode disclosure");
        bad.put(b64("[\"s\",1]x"), "failed to unmarshal");
        bad.put(b64("[\"s\",1][]"), "failed to unmarshal");
        bad.put(b64("﻿[\"s\",1]"), "failed to unmarshal");
        bad.put(b64("{}"), "failed to unmarshal");
        bad.put(b64("null"), "failed to unmarshal");
        bad.put(disc("['s']"), "expected 2 or 3 elements, got 1");
        bad.put(disc("['s','n',1,2]"), "expected 2 or 3 elements, got 4");
        bad.put(disc("[1,2]"), "salt must be a string");
        bad.put(disc("['s',2,3]"), "field name must be a string");
        for (Map.Entry<String, String> e : bad.entrySet()) {
            refused(e.getValue(), () -> SDJWT.decodeDisclosures(List.of(e.getKey())));
            refused(e.getValue(), () -> SDJWTReconstruct.reconstruct(json("{}"), List.of(e.getKey()), true));
        }
    }

    private static Map<String, Object> reconstruct(String payload, String... disclosures) throws Exception {
        return SDJWTReconstruct.reconstruct(json(payload), Arrays.asList(disclosures), true);
    }

    @Test
    void reconstruction() throws Exception {
        String name = disc("['s','name','v']");
        String elem = disc("['s','e']");
        String h = hash(name);
        String he = hash(elem);
        // CM-037, CM-038 (no _sd_alg means sha-256), CM-052
        assertEquals(json("{'o':{'name':'v'},'t':['e']}"), reconstruct(
                "{'o':{'_sd':['" + h + "']},'t':[{'...':'" + he + "'}]}", "", name, null, elem));
        assertEquals(json("{'name':'v'}"), reconstruct("{'_sd_alg':'sha-256','_sd':['" + h + "']}", name));
        // CM-039
        refused("unsupported _sd_alg", () -> reconstruct("{'_sd_alg':'md5'}"));
        assertEquals(Map.of(), SDJWTReconstruct.reconstruct(json("{'_sd_alg':'md5'}"), List.of(), false));
        refused("unsupported sd_alg",
                () -> SDJWTReconstruct.reconstruct(json("{'_sd_alg':'md5'}"), List.of(name), false));
        // CM-040, CM-041
        assertEquals(json("{'a':1}"), reconstruct("{'a':1,'_sd':['" + h + "']}"));
        assertEquals(json("{'t':[{'...':'zz'}]}"), reconstruct("{'t':[{'...':'zz'}]}"));
        // CM-042
        String inner = disc("['s2','i']");
        String outer = disc("['s1','list',[{'...':'" + hash(inner) + "'}]]");
        String root = "{'_sd':['" + hash(outer) + "']}";
        assertEquals(json("{'list':[{'...':'" + hash(inner) + "'}]}"), reconstruct(root, outer));
        assertEquals(json("{'list':['i']}"), reconstruct(root, outer, inner));
        assertEquals(Map.of(), reconstruct(root));
        // CM-043, CM-044
        refused("matches nothing in the payload", () -> reconstruct("{}", name));
        refused("sent more than once", () -> reconstruct("{'_sd':['" + h + "']}", name, name));
        // CM-045
        refused("duplicate digest", () -> reconstruct("{'_sd':['z','z']}"));
        refused("duplicate digest", () -> reconstruct("{'t':[{'...':'z'},{'...':'z'}]}"));
        // CM-046
        for (String twice : List.of("{'a':{'_sd':['z']},'b':{'_sd':['z']}}", "{'a':[{'...':'z'}],'b':[{'...':'z'}]}",
                "{'_sd':['z'],'b':[{'...':'z'}]}")) {
            refused("referenced more than once", () -> reconstruct(twice));
        }
        refused("referenced more than once",
                () -> reconstruct("{'a':{'_sd':['" + h + "']},'b':{'_sd':['" + h + "']}}", name));
        // CM-047, CM-048, CM-049
        refused("array element disclosure used in object context",
                () -> reconstruct("{'_sd':['" + he + "']}", elem));
        refused("object field disclosure used in array context",
                () -> reconstruct("{'t':[{'...':'" + h + "'}]}", name));
        refused("duplicate field", () -> reconstruct("{'name':0,'_sd':['" + h + "']}", name));
        // the input map is not changed
        Map<String, Object> in = json("{'o':{'_sd':['" + h + "']}}");
        SDJWTReconstruct.reconstruct(in, new ArrayList<>(List.of(name)), true);
        assertEquals(json("{'o':{'_sd':['" + h + "']}}"), in);
    }
}
