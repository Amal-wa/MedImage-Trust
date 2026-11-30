package tn.medimagetrust.common.token;

import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Vecteurs officiels PASERK {@code k4.pid} ({@code paseto-standard/test-vectors}, {@code PASERK/k4.pid.json}). */
@Tag("SEC02")
@DisplayName("PASERK k4.pid : vecteurs officiels, k4.public")
class PaserkVectorsTest {

    @TestFactory
    @DisplayName("Chaque vecteur k4.pid valide est retrouvé ; chaque expect-fail est refusé")
    List<DynamicTest> officialVectors() throws IOException {
        JsonObject root = Vectors.load("k4.pid.json");
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            byte[] key = Vectors.hex(t.getString("key"));
            if (t.getBoolean("expect-fail")) {
                tests.add(DynamicTest.dynamicTest(t.getString("name") + " refusé",
                        () -> assertThrows(IllegalArgumentException.class, () -> Paserk.k4PidOfRaw(key))));
            } else {
                String expected = t.getString("paserk");
                tests.add(DynamicTest.dynamicTest(t.getString("name"),
                        () -> assertEquals(expected, Paserk.k4PidOfRaw(key))));
            }
        }
        assertEquals(5, tests.size());
        return tests;
    }

    @Test
    @DisplayName("k4.public : aller-retour, et k4.pid de la clé JCA égal à celui des octets bruts")
    void k4PublicRoundTrip() throws Exception {
        PublicKey pk = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
        String paserk = Paserk.k4Public(pk);
        assertTrue(paserk.startsWith("k4.public."));
        PublicKey back = Paserk.parseK4Public(paserk);
        assertArrayEquals(Ed25519Keys.raw(pk), Ed25519Keys.raw(back));
        assertEquals(Paserk.k4PidOfRaw(Ed25519Keys.raw(pk)), Paserk.k4Pid(pk));
        assertEquals(7 + 44, Paserk.k4Pid(pk).length());
    }

    @Test
    @DisplayName("k4.public d'une autre version (k3.public) ou de mauvaise longueur : refusé")
    void wrongVersionRejected() throws Exception {
        PublicKey pk = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
        String body = Paserk.k4Public(pk).substring("k4.public.".length());
        assertThrows(IllegalArgumentException.class, () -> Paserk.parseK4Public("k3.public." + body));
        assertThrows(IllegalArgumentException.class, () -> Paserk.parseK4Public("k4.public." + body.substring(4)));
    }
}
