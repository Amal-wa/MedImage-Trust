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
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Vecteurs officiels PASETO v4 ({@code paseto-standard/test-vectors}, {@code v4.json}) : tous les cas
 * {@code v4.public} valides (vérification et signature, Ed25519 étant déterministe) et tous les cas
 * {@code expect-fail}, qui doivent être refusés par la vérification {@code v4.public} (y compris les jetons
 * {@code v4.local} et {@code v3.local} : confusion d'algorithme).
 */
@Tag("SEC02")
@DisplayName("PASETO v4.public : vecteurs officiels")
class PasetoV4VectorsTest {

    /** Clé publique des cas 4-S, utilisée pour les cas d'échec qui n'en donnent pas. */
    private static PublicKey defaultPublicKey(JsonObject root) {
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            if (t.containsKey("public-key")) {
                return Ed25519Keys.publicKey(Vectors.hex(t.getString("public-key")));
            }
        }
        throw new IllegalStateException("aucune clé publique dans les vecteurs");
    }

    private static byte[] utf8(JsonObject t, String field) {
        return t.isNull(field) ? new byte[0] : t.getString(field).getBytes(StandardCharsets.UTF_8);
    }

    @TestFactory
    @DisplayName("Chaque vecteur v4.public valide se vérifie et se re-signe à l'identique ; chaque expect-fail est refusé")
    List<DynamicTest> officialVectors() throws IOException {
        JsonObject root = Vectors.load("v4.json");
        PublicKey fallback = defaultPublicKey(root);
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            String name = t.getString("name");
            String token = t.getString("token");
            boolean expectFail = t.getBoolean("expect-fail");
            boolean publicCase = token.startsWith(PasetoV4Public.HEADER) || t.containsKey("public-key");
            if (!expectFail && !publicCase) {
                continue; // vecteurs v4.local valides : hors du périmètre (seul v4.public est implémenté)
            }
            PublicKey pk = t.containsKey("public-key")
                    ? Ed25519Keys.publicKey(Vectors.hex(t.getString("public-key"))) : fallback;
            byte[] implicit = utf8(t, "implicit-assertion");
            if (expectFail) {
                tests.add(DynamicTest.dynamicTest(name + " (expect-fail) refusé", () -> {
                    InvalidTokenException e = assertThrows(InvalidTokenException.class,
                            () -> PasetoV4Public.verify(token, implicit, pk));
                    assertEquals(InvalidTokenException.MESSAGE, e.getMessage());
                }));
            } else {
                byte[] payload = utf8(t, "payload");
                byte[] footer = utf8(t, "footer");
                tests.add(DynamicTest.dynamicTest(name + " vérifié", () -> {
                    PasetoV4Public.Verified ok = PasetoV4Public.verify(token, implicit, pk);
                    assertArrayEquals(payload, ok.message());
                    assertArrayEquals(footer, ok.footer());
                }));
                tests.add(DynamicTest.dynamicTest(name + " re-signé à l'identique", () -> {
                    PrivateKey sk = Ed25519Keys.privateKeyFromSeed(Vectors.hex(t.getString("secret-key-seed")));
                    assertEquals(token, PasetoV4Public.sign(payload, footer, implicit, sk));
                }));
            }
        }
        return tests;
    }

    @Test
    @DisplayName("Couverture : 3 cas v4.public valides et 5 cas expect-fail exercés")
    void coverage() throws IOException {
        JsonObject root = Vectors.load("v4.json");
        int valid = 0;
        int fail = 0;
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            if (t.getBoolean("expect-fail")) {
                fail++;
            } else if (t.getString("token").startsWith(PasetoV4Public.HEADER)) {
                valid++;
            }
        }
        assertEquals(3, valid);
        assertEquals(5, fail);
        assertTrue(root.getString("name").contains("v4"));
    }
}
