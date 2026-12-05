package tn.medimagetrust.common.token;

import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Vecteurs officiels PASETO v4 ({@code paseto-standard/test-vectors}, {@code v4.json}) pour {@code v4.local} : les neuf
 * cas valides 4-E se déchiffrent et se rechiffrent à l'identique (nonce du vecteur), et les cinq cas
 * {@code expect-fail} sont refusés par le déchiffrement {@code v4.local} (jeton {@code v4.public}, {@code v3.local},
 * étiquette ou clé fausses).
 */
@Tag("SEC02")
@DisplayName("PASETO v4.local : vecteurs officiels")
class PasetoV4LocalVectorsTest {

    private static byte[] utf8(JsonObject t, String field) {
        return t.isNull(field) ? new byte[0] : t.getString(field).getBytes(StandardCharsets.UTF_8);
    }

    /** Clé des cas 4-E, utilisée pour les cas d'échec qui n'en donnent pas. */
    private static byte[] defaultKey(JsonObject root) {
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            if (t.containsKey("key") && !t.isNull("key")) {
                return Vectors.hex(t.getString("key"));
            }
        }
        throw new IllegalStateException("aucune clé symétrique dans les vecteurs");
    }

    @TestFactory
    @DisplayName("Chaque vecteur v4.local valide se déchiffre et se rechiffre à l'identique ; chaque expect-fail est refusé")
    List<DynamicTest> officialVectors() throws IOException {
        JsonObject root = Vectors.load("v4.json");
        byte[] fallback = defaultKey(root);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            String name = t.getString("name");
            String token = t.getString("token");
            boolean expectFail = t.getBoolean("expect-fail");
            boolean localCase = name.startsWith("4-E-");
            if (!expectFail && !localCase) {
                continue; // cas v4.public : PasetoV4VectorsTest
            }
            byte[] key = t.containsKey("key") && !t.isNull("key") ? Vectors.hex(t.getString("key")) : fallback;
            byte[] implicit = utf8(t, "implicit-assertion");
            if (expectFail) {
                tests.add(DynamicTest.dynamicTest(name + " (expect-fail) refusé", () -> {
                    InvalidTokenException e = assertThrows(InvalidTokenException.class,
                            () -> PasetoV4Local.decrypt(token, key, implicit));
                    assertEquals(InvalidTokenException.MESSAGE, e.getMessage());
                }));
            } else {
                byte[] payload = utf8(t, "payload");
                byte[] footer = utf8(t, "footer");
                byte[] nonce = Vectors.hex(t.getString("nonce"));
                tests.add(DynamicTest.dynamicTest(name + " déchiffré", () -> {
                    PasetoV4Local.Decrypted ok = PasetoV4Local.decrypt(token, key, implicit);
                    assertArrayEquals(payload, ok.message());
                    assertArrayEquals(footer, ok.footer());
                }));
                tests.add(DynamicTest.dynamicTest(name + " rechiffré à l'identique", () ->
                        assertEquals(token, PasetoV4Local.encrypt(payload, key, footer, implicit, nonce))));
            }
        }
        assertEquals(9 * 2 + 5, tests.size(), "9 cas 4-E (deux tests chacun) et 5 cas expect-fail");
        return tests;
    }

    @Test
    @DisplayName("Assertion implicite, pied, clé ou un octet modifiés : refus ; deux chiffrements diffèrent (nonce aléatoire)")
    void tamperingRefused() {
        SecureRandom random = new SecureRandom();
        byte[] key = new byte[32];
        random.nextBytes(key);
        byte[] other = new byte[32];
        random.nextBytes(other);
        byte[] m = "{\"jti\":\"x\"}".getBytes(StandardCharsets.UTF_8);
        byte[] f = "{\"kid\":\"k\"}".getBytes(StandardCharsets.UTF_8);
        byte[] i = "pwa".getBytes(StandardCharsets.UTF_8);
        String token = PasetoV4Local.encrypt(m, key, f, i, random);
        assertArrayEquals(m, PasetoV4Local.decrypt(token, key, i).message());
        assertNotEquals(token, PasetoV4Local.encrypt(m, key, f, i, random));
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(token, key, "autre".getBytes(
                StandardCharsets.UTF_8)));
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(token, key, null));
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(token, other, i));
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(token, null, i));
        String body = token.substring(PasetoV4Local.HEADER.length(), token.lastIndexOf('.'));
        String footer = token.substring(token.lastIndexOf('.'));
        char c = body.charAt(60);
        String flipped = PasetoV4Local.HEADER + body.substring(0, 60) + (c == 'A' ? 'B' : 'A') + body.substring(61)
                + footer;
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(flipped, key, i));
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(
                PasetoV4Local.HEADER + body + "." + Base64Url.encode("{\"kid\":\"z\"}".getBytes(
                        StandardCharsets.UTF_8)), key, i), "pied remplacé");
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(
                token.replace(PasetoV4Local.HEADER, "v4.public."), key, i), "en-tête d'une autre sorte");
        assertThrows(InvalidTokenException.class, () -> PasetoV4Local.decrypt(
                token.toUpperCase(java.util.Locale.ROOT), key, i));
    }

    @Test
    @DisplayName("Couverture : 9 cas v4.local valides et 5 cas expect-fail exercés")
    void coverage() throws IOException {
        JsonObject root = Vectors.load("v4.json");
        int valid = 0;
        int fail = 0;
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            if (t.getBoolean("expect-fail")) {
                fail++;
            } else if (t.getString("token").startsWith(PasetoV4Local.HEADER)) {
                valid++;
            }
        }
        assertEquals(9, valid);
        assertEquals(5, fail);
    }
}
