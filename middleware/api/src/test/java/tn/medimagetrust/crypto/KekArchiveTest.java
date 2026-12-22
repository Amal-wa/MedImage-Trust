package tn.medimagetrust.crypto;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.SortedMap;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Archive des KEK : relue à l'identique, refus unique, paramètres bornés")
class KekArchiveTest {

    private static char[] passphrase;
    private static Map<Integer, SecretKey> keks;
    private static byte[] archive;

    private static char[] random() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b).toCharArray();
    }

    @BeforeAll
    static void seal() {
        passphrase = random();
        keks = Map.of(1, AesGcm.generateKey(), 513, AesGcm.generateKey(), 65_535, AesGcm.generateKey());
        archive = KekArchive.seal(keks, passphrase);
    }

    private static String refusal(byte[] file, char[] phrase) {
        return assertThrows(IllegalArgumentException.class, () -> KekArchive.open(file, phrase)).getMessage();
    }

    @Test
    @DisplayName("Aller-retour : mêmes kid, mêmes octets ; aucune KEK en clair dans le fichier")
    void roundTrip() {
        SortedMap<Integer, SecretKey> read = KekArchive.open(archive, passphrase);
        assertEquals(keks.keySet(), read.keySet());
        String raw = new String(archive, StandardCharsets.ISO_8859_1);
        keks.forEach((kid, kek) -> {
            assertArrayEquals(kek.getEncoded(), read.get(kid).getEncoded());
            assertFalse(raw.contains(new String(kek.getEncoded(), StandardCharsets.ISO_8859_1)));
        });
    }

    @Test
    @DisplayName("Phrase fausse, octet modifié, fichier tronqué : même message")
    void sameRefusal() {
        String expected = refusal(archive, random());
        // en-tête (sel), nonce, chiffré, étiquette
        for (int position : new int[] {20, 40, 60, archive.length - 1}) {
            byte[] changed = archive.clone();
            changed[position] ^= 1;
            assertEquals(expected, refusal(changed, passphrase), "octet " + position);
        }
        assertEquals(expected, refusal(java.util.Arrays.copyOf(archive, archive.length - 1), passphrase));
        assertEquals(expected, refusal(new byte[0], passphrase));
        assertEquals(expected, refusal(null, passphrase));
    }

    @Test
    @DisplayName("Paramètres Argon2id affaiblis ou démesurés : refusés avant le calcul")
    void boundedParameters() {
        for (int[] change : new int[][] {{8, 0x7F}, {8, 0x00}, {15, 0x7F}, {15, 0x01}, {16, 0x05}}) {
            byte[] changed = archive.clone();
            changed[change[0]] = (byte) change[1];
            if (java.util.Arrays.equals(changed, archive)) {
                changed[9] = 0; // mémoire : 262 144 Kio = 0x00040000
            }
            long start = System.nanoTime();
            refusal(changed, passphrase);
            assertTrue(System.nanoTime() - start < 100_000_000L, "aucun calcul Argon2id");
        }
    }

    @Test
    @DisplayName("Phrase de passe : 20 à 256 points de code, comparée en NFKC ; aucune KEK : refus")
    void passphraseRules() {
        assertFalse(KekArchive.acceptable(null));
        assertFalse(KekArchive.acceptable("x".repeat(19).toCharArray()));
        assertTrue(KekArchive.acceptable("x".repeat(20).toCharArray()));
        assertFalse(KekArchive.acceptable("x".repeat(257).toCharArray()));
        assertThrows(IllegalArgumentException.class, () -> KekArchive.seal(Map.of(), passphrase));
        assertThrows(IllegalArgumentException.class, () -> KekArchive.seal(keks, "x".repeat(19).toCharArray()));
        String base = new String(random());
        byte[] composed = KekArchive.seal(keks, (base + "\u00e9").toCharArray());
        assertEquals(3, KekArchive.open(composed, (base + "e\u0301").toCharArray()).size());
    }
}
