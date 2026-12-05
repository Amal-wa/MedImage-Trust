package tn.medimagetrust.common.token;

import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Vecteurs officiels PASERK {@code k4.lid} ({@code paseto-standard/test-vectors}, {@code PASERK/k4.lid.json}, licence
 * ISC), copiés sans modification dans {@code src/test/resources/vectors/k4.lid.json}.
 */
@Tag("SEC02")
@DisplayName("PASERK k4.lid : vecteurs officiels, pied des jetons v4.local")
class PaserkLidVectorsTest {

    @TestFactory
    @DisplayName("Chaque vecteur k4.lid valide est retrouvé ; chaque expect-fail est refusé")
    List<DynamicTest> officialVectors() throws IOException {
        JsonObject root = Vectors.load("k4.lid.json");
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonValue v : root.getJsonArray("tests")) {
            JsonObject t = v.asJsonObject();
            byte[] key = Vectors.hex(t.getString("key"));
            if (t.getBoolean("expect-fail")) {
                tests.add(DynamicTest.dynamicTest(t.getString("name") + " refusé",
                        () -> assertThrows(IllegalArgumentException.class, () -> Paserk.k4Lid(key))));
            } else {
                String expected = t.getString("paserk");
                tests.add(DynamicTest.dynamicTest(t.getString("name"),
                        () -> assertEquals(expected, Paserk.k4Lid(key))));
            }
        }
        assertEquals(4, tests.size());
        return tests;
    }

    @Test
    @DisplayName("Pied {\"kid\":\"k4.lid.…\"} : aller-retour ; k4.pid, autre clé ou forme refusés")
    void footer() {
        String lid = Paserk.k4Lid(new byte[32]);
        assertEquals(lid, LocalKeyFooter.parse(new LocalKeyFooter(lid).toBytes()).localKeyId());
        assertThrows(IllegalArgumentException.class, () -> new LocalKeyFooter(lid.replace("k4.lid.", "k4.pid.")));
        assertThrows(IllegalArgumentException.class, () -> LocalKeyFooter.parse(
                ("{\"kid\":\"" + lid + "\",\"x\":1}").getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertThrows(IllegalArgumentException.class, () -> LocalKeyFooter.parse(
                "{\"kid\":\"k4.lid.court\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }
}
