package tn.medimagetrust.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Jeton S, format 2 (SEC-D01, SEC-K02 ; dossier §4.2) : 64 octets sans octet en clair, sous-clé par émission, AAD liée
 * à la version, à l'émission, à l'émetteur et au kid ; version et zéros du clair vérifiés à l'ouverture.
 */
class TokenSTest {

    private static final int KID = 1;
    private static final int ISSUER = 0x0A0B0C0D;
    private static final int VERSION = CryptoService.TOKEN_FORMAT_VERSION;
    private static final int NONCE_TEST_COUNT = 100_000;

    private InMemoryKeyProvider keys;
    private CryptoService crypto;
    private byte[] emission;
    private byte[] reference;

    @BeforeEach
    void setUp() {
        keys = new InMemoryKeyProvider();
        keys.registerNewKek(KID);
        keys.registerNewKek(2);
        crypto = new CryptoService(keys);
        SecureRandom rnd = new SecureRandom();
        emission = new byte[16];
        rnd.nextBytes(emission);
        reference = new byte[16];
        rnd.nextBytes(reference);
    }

    /** Vérifie le refus et l'absence de détail : même type, même message, aucune cause. */
    private static void assertRefused(Supplier<byte[]> op) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, op::get);
        assertEquals("Déchiffrement refusé", e.getMessage());
        assertNull(e.getCause());
    }

    /** Texte clair conforme : référence ‖ version ‖ 19 zéros. */
    private byte[] plaintext() {
        byte[] p = new byte[CryptoService.TOKEN_PLAINTEXT_BYTES];
        System.arraycopy(reference, 0, p, 0, 16);
        p[16] = (byte) VERSION;
        return p;
    }

    @Test
    @DisplayName("Aller-retour : 64 octets scellés (taille de la partition S), référence retrouvée")
    void allerRetour() {
        byte[] sealed = crypto.sealTokenS(KID, VERSION, emission, ISSUER, reference);
        assertEquals(64, sealed.length);
        assertEquals(64, CryptoService.TOKEN_SEALED_BYTES);
        assertArrayEquals(reference, crypto.openTokenS(KID, VERSION, emission, ISSUER, sealed));
    }

    @Test
    @DisplayName("Refus si le kid, la version, l'émission ou l'émetteur fournis par l'appelant changent")
    void refusSiContexteChange() {
        byte[] sealed = crypto.sealTokenS(KID, VERSION, emission, ISSUER, reference);
        byte[] autreEmission = emission.clone();
        autreEmission[15] ^= 0x01;
        assertRefused(() -> crypto.openTokenS(2, VERSION, emission, ISSUER, sealed));
        assertRefused(() -> crypto.openTokenS(99, VERSION, emission, ISSUER, sealed));
        assertRefused(() -> crypto.openTokenS(KID, VERSION, autreEmission, ISSUER, sealed));
        assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER + 1, sealed));
        assertRefused(() -> crypto.openTokenS(KID, 0x01, emission, ISSUER, sealed));
        assertRefused(() -> crypto.openTokenS(KID, 0x03, emission, ISSUER, sealed));
        assertRefused(() -> crypto.openTokenS(KID, -1, emission, ISSUER, sealed));
        assertRefused(() -> crypto.openTokenS(KID, 0x102, emission, ISSUER, sealed));
    }

    @Tag("SEC-K06")
    @Test
    @DisplayName("Refus si un octet du nonce, du chiffré ou de l'étiquette est modifié")
    void refusSiOctetModifie() {
        byte[] sealed = crypto.sealTokenS(KID, VERSION, emission, ISSUER, reference);
        for (int i : new int[] {0, 11, 12, 30, 47, 48, 55, 63}) { // nonce, chiffré, étiquette
            byte[] t = sealed.clone();
            t[i] ^= 0x01;
            assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER, t));
        }
    }

    @Test
    @DisplayName("Clair modifié : un octet de bourrage non nul, ou une autre version dans le clair, est refusé")
    void refusSiClairNonConforme() {
        // Témoin : le clair conforme, scellé par la même voie, s'ouvre.
        byte[] ok = crypto.sealTokenPlaintext(KID, VERSION, emission, ISSUER, plaintext());
        assertArrayEquals(reference, crypto.openTokenS(KID, VERSION, emission, ISSUER, ok));
        for (int i = 17; i < CryptoService.TOKEN_PLAINTEXT_BYTES; i++) {
            byte[] p = plaintext();
            p[i] = (byte) 0x80;
            byte[] sealed = crypto.sealTokenPlaintext(KID, VERSION, emission, ISSUER, p);
            assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER, sealed));
        }
        for (int v : new int[] {0x00, 0x01, 0x03, 0xFF}) {
            byte[] p = plaintext();
            p[16] = (byte) v;
            byte[] sealed = crypto.sealTokenPlaintext(KID, VERSION, emission, ISSUER, p);
            assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER, sealed));
        }
    }

    @Test
    @DisplayName("Tailles et version invalides : refus au scellement comme à l'ouverture")
    void taillesInvalides() {
        assertThrows(IllegalArgumentException.class,
                () -> crypto.sealTokenS(KID, VERSION, emission, ISSUER, new byte[15]));
        assertThrows(IllegalArgumentException.class,
                () -> crypto.sealTokenS(KID, VERSION, emission, ISSUER, new byte[17]));
        assertThrows(IllegalArgumentException.class, () -> crypto.sealTokenS(KID, VERSION, emission, ISSUER, null));
        assertThrows(IllegalArgumentException.class,
                () -> crypto.sealTokenS(KID, VERSION, new byte[15], ISSUER, reference));
        assertThrows(IllegalArgumentException.class, () -> crypto.sealTokenS(KID, VERSION, null, ISSUER, reference));
        assertThrows(IllegalArgumentException.class,
                () -> crypto.sealTokenS(65_536, VERSION, emission, ISSUER, reference));
        assertThrows(IllegalArgumentException.class, () -> crypto.sealTokenS(KID, 0x01, emission, ISSUER, reference));
        assertThrows(IllegalArgumentException.class,
                () -> crypto.sealTokenPlaintext(KID, VERSION, emission, ISSUER, new byte[35]));
        byte[] sealed = crypto.sealTokenS(KID, VERSION, emission, ISSUER, reference);
        assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER, Arrays.copyOf(sealed, 63)));
        assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER, Arrays.copyOf(sealed, 65)));
        assertRefused(() -> crypto.openTokenS(KID, VERSION, emission, ISSUER, null));
        assertRefused(() -> crypto.openTokenS(KID, VERSION, new byte[17], ISSUER, sealed));
    }

    @Test
    @DisplayName("Format exact : AAD = \"MIT-S-v1\" ‖ version ‖ emissionId ‖ issuerId(4) ‖ kid(2) ; K_S = HKDF(K_tok, …)")
    void formatExactSousCleEtAad() {
        byte[] aad = CryptoService.tokenAad(0x0102, VERSION, emission, ISSUER);
        assertEquals(8 + 1 + 16 + 4 + 2, aad.length);
        assertArrayEquals("MIT-S-v1".getBytes(StandardCharsets.US_ASCII), Arrays.copyOf(aad, 8));
        assertEquals(VERSION, aad[8]);
        assertArrayEquals(emission, Arrays.copyOfRange(aad, 9, 25));
        assertArrayEquals(new byte[] {0x0A, 0x0B, 0x0C, 0x0D, 0x01, 0x02}, Arrays.copyOfRange(aad, 25, 31));

        // Reconstruction indépendante : K_tok → K_S → AES-GCM avec la même AAD ; clair = référence ‖ version ‖ zéros.
        byte[] sealed = crypto.sealTokenS(KID, VERSION, emission, ISSUER, reference);
        byte[] kTok = Hkdf.derive(keys.kek(KID).getEncoded(), null, KeyDerivation.kidInfo("MIT-KTOK-v1", KID), 32);
        byte[] info = new byte[8 + 1 + 16];
        System.arraycopy("MIT-S-v1".getBytes(StandardCharsets.US_ASCII), 0, info, 0, 8);
        System.arraycopy(emission, 0, info, 9, 16);
        SecretKey kS = new SecretKeySpec(Hkdf.derive(kTok, null, info, 32), "AES");
        assertArrayEquals(plaintext(),
                AesGcm.decrypt(kS, sealed, CryptoService.tokenAad(KID, VERSION, emission, ISSUER)));
    }

    @Tag("SEC-K02")
    @Test
    @DisplayName("Critère d'acceptation : 100 000 chiffrements, 0 nonce en double")
    void centMilleNoncesSansDoublon() {
        Set<ByteBuffer> nonces = new HashSet<>(2 * NONCE_TEST_COUNT);
        int duplicates = 0;
        for (int i = 0; i < NONCE_TEST_COUNT; i++) {
            byte[] sealed = crypto.sealTokenS(KID, VERSION, emission, ISSUER, reference);
            if (!nonces.add(ByteBuffer.wrap(Arrays.copyOf(sealed, 12)))) {
                duplicates++;
            }
        }
        System.out.println("[MESURE] jeton S : " + NONCE_TEST_COUNT + " chiffrements, nonces en double = "
                + duplicates);
        assertEquals(0, duplicates);
        assertEquals(NONCE_TEST_COUNT, nonces.size());
    }
}
