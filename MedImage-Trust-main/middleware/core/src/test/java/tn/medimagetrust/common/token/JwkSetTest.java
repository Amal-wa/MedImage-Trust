package tn.medimagetrust.common.token;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("JWK Ed25519 (RFC 8037) : sérialisation, lecture, clés ignorées")
class JwkSetTest {

    private static PublicKey newKey() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
    }

    private static String jwk(String kty, String crv, PublicKey key, String kid, String extra) {
        return "{\"kty\":\"" + kty + "\",\"crv\":\"" + crv + "\",\"x\":\"" + Base64Url.encode(Ed25519Keys.raw(key))
                + "\",\"kid\":\"" + kid + "\"" + extra + "}";
    }

    @Test
    @DisplayName("Aller-retour : format {\"keys\":[{kty, crv, x, kid, use, key_ops}]}")
    void roundTrip() throws Exception {
        PublicKey a = newKey();
        PublicKey b = newKey();
        JwkSet set = JwkSet.of(List.of(a, b));
        String json = set.toJson();
        assertTrue(json.contains("\"kty\":\"OKP\""));
        assertTrue(json.contains("\"crv\":\"Ed25519\""));
        assertTrue(json.contains("\"use\":\"sig\""));
        assertTrue(json.contains("\"key_ops\":[\"verify\"]"));
        JwkSet back = JwkSet.parse(json);
        assertEquals(set.paserkIds(), back.paserkIds());
        assertArrayEquals(Ed25519Keys.raw(a), Ed25519Keys.raw(back.find(Paserk.k4Pid(a)).orElseThrow()));
    }

    @Test
    @DisplayName("Ignorées : kty ou crv différents, kid qui n'est pas celui de x, partie privée, use ou key_ops étrangers")
    void ignored() throws Exception {
        PublicKey k = newKey();
        String pid = Paserk.k4Pid(k);
        String doc = "{\"keys\":["
                + jwk("EC", "Ed25519", k, pid, "") + ","
                + jwk("OKP", "X25519", k, pid, "") + ","
                + jwk("OKP", "Ed25519", k, Paserk.k4Pid(newKey()), "") + ","
                + jwk("OKP", "Ed25519", k, pid, ",\"d\":\"AAAA\"") + ","
                + jwk("OKP", "Ed25519", k, pid, ",\"use\":\"enc\"") + ","
                + jwk("OKP", "Ed25519", k, pid, ",\"key_ops\":[\"sign\"]") + ","
                + "\"pas un objet\"]}";
        assertTrue(JwkSet.parse(doc).paserkIds().isEmpty());
        String good = "{\"keys\":[" + jwk("OKP", "Ed25519", k, pid, "") + "]}";
        assertEquals(1, JwkSet.parse(good).paserkIds().size());
    }

    @Test
    @DisplayName("Document mal formé : refus")
    void malformed() {
        assertThrows(IllegalArgumentException.class, () -> JwkSet.parse("[]"));
        assertThrows(IllegalArgumentException.class, () -> JwkSet.parse("{\"keys\":{}}"));
        assertThrows(IllegalArgumentException.class, () -> JwkSet.parse("pas du json"));
        assertThrows(IllegalArgumentException.class, () -> JwkSet.parse((String) null));
    }
}
