package tn.medimagetrust.iam.mfa;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("SEC02")
@DisplayName("Secret TOTP au repos (AES-256-GCM, AAD MIT-TOTP-v1 ‖ compte) et codes de secours")
class TotpSecretCipherTest {

    private static SecretKey aes() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g.generateKey();
    }

    @Test
    @DisplayName("Aller-retour ; autre compte, autre clé, octet modifié : refus sans détail")
    void roundTrip() throws Exception {
        SecretKey key = aes();
        TotpSecretCipher cipher = new TotpSecretCipher(() -> key, new SecureRandom());
        UUID account = UUID.randomUUID();
        byte[] secret = Totp.newSecret(new SecureRandom());
        byte[] sealed = cipher.seal(account, secret);
        assertEquals(TotpSecretCipher.SEALED_BYTES, sealed.length);
        assertArrayEquals(secret, cipher.open(account, sealed));
        assertNotEquals(java.util.Arrays.toString(sealed), java.util.Arrays.toString(cipher.seal(account, secret)),
                "nonce neuf à chaque chiffrement");
        assertThrows(IllegalStateException.class, () -> cipher.open(UUID.randomUUID(), sealed), "autre compte");
        SecretKey other = aes();
        assertThrows(IllegalStateException.class,
                () -> new TotpSecretCipher(() -> other, new SecureRandom()).open(account, sealed), "autre clé");
        byte[] tampered = sealed.clone();
        tampered[20] ^= 1;
        assertThrows(IllegalStateException.class, () -> cipher.open(account, tampered), "octet modifié");
        assertThrows(IllegalStateException.class,
                () -> new TotpSecretCipher(() -> null, new SecureRandom()).seal(account, secret), "clé absente");
    }

    @Test
    @DisplayName("Codes de secours : 10 codes de 10 caractères sans ambiguïté ; saisie normalisée")
    void recoveryCodes() {
        List<String> codes = RecoveryCodes.generate(new SecureRandom());
        assertEquals(10, codes.size());
        assertEquals(10, codes.stream().distinct().count());
        for (String c : codes) {
            assertEquals(c, RecoveryCodes.canonical(c));
            assertEquals(c, RecoveryCodes.canonical(c.toLowerCase().substring(0, 5) + "-" + c.substring(5)));
        }
        assertNull(RecoveryCodes.canonical("O0I1L-ABCDE"), "caractères ambigus refusés");
        assertNull(RecoveryCodes.canonical("ABC"));
    }
}
