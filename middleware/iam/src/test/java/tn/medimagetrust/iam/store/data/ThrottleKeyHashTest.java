package tn.medimagetrust.iam.store.data;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Clé des lignes de {@code login_throttle} : HMAC-SHA256 avec une clé secrète de 256 bits du magasin Elytron, et non
 * plus SHA-256 simple (un SHA-256 d'une adresse IPv4 se renverse en parcourant les 2<sup>32</sup> adresses).
 */
@Tag("SEC02")
@DisplayName("Ralentissement : adresse et identifiant pseudonymisés par HMAC-SHA256 (clé secrète), pas par SHA-256")
class ThrottleKeyHashTest {

    private static final ThrottleStore.Scope IP = ThrottleStore.Scope.IP;

    @Test
    @DisplayName("Même clé, même adresse : même valeur ; HMAC-SHA256 de « portée:valeur », 32 octets")
    void deterministic() throws Exception {
        SecretKey key = key();
        byte[] a = RepositoryThrottleStore.keyHash(key, IP, "203.0.113.7");
        assertArrayEquals(a, RepositoryThrottleStore.keyHash(key, IP, "203.0.113.7"));
        assertEquals(32, a.length);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key.getEncoded(), "HmacSHA256"));
        assertArrayEquals(mac.doFinal("IP:203.0.113.7".getBytes(StandardCharsets.UTF_8)), a, "référence JCA");
    }

    @Test
    @DisplayName("Sans la clé : la valeur ne correspond à aucun SHA-256 simple ; autre clé : autre valeur")
    void notPlainSha256() throws Exception {
        SecretKey key = key();
        String ip = "203.0.113.7";
        byte[] keyed = RepositoryThrottleStore.keyHash(key, IP, ip);
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        assertFalse(MessageDigest.isEqual(keyed, sha.digest(("IP:" + ip).getBytes(StandardCharsets.UTF_8))),
                "pas SHA-256(portée:adresse)");
        assertFalse(MessageDigest.isEqual(keyed, sha.digest(ip.getBytes(StandardCharsets.UTF_8))),
                "pas SHA-256(adresse)");
        assertFalse(MessageDigest.isEqual(keyed, RepositoryThrottleStore.keyHash(key(), IP, ip)), "autre clé");
        assertFalse(MessageDigest.isEqual(keyed, RepositoryThrottleStore.keyHash(key, ThrottleStore.Scope.LOGIN, ip)),
                "portées séparées");
    }

    @Test
    @DisplayName("Clé absente ou de mauvaise taille : refus (échec fermé)")
    void keyRequired() {
        assertThrows(IllegalStateException.class, () -> RepositoryThrottleStore.keyHash(null, IP, "203.0.113.7"));
        assertThrows(IllegalStateException.class, () -> RepositoryThrottleStore.keyHash(
                new SecretKeySpec(new byte[16], "HmacSHA256"), IP, "203.0.113.7"));
    }

    private static SecretKey key() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("HmacSHA256");
        g.init(256);
        return g.generateKey();
    }
}
