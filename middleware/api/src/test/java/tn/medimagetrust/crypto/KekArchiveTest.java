package tn.medimagetrust.crypto;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.ByteBuffer;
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

    private static byte[] with(int offset, int value) {
        byte[] changed = archive.clone();
        ByteBuffer.wrap(changed).putInt(offset, value);
        return changed;
    }

    /** Refus avec le message unique, sans calcul Argon2id (256 Mio et plusieurs dixièmes de seconde). */
    private static void refusedAtOnce(byte[] forged, String what) {
        long start = System.nanoTime();
        assertEquals("Archive refusée : phrase de passe fausse ou fichier modifié", refusal(forged, passphrase), what);
        assertTrue(System.nanoTime() - start < 100_000_000L, what + " : aucun calcul Argon2id");
    }

    @Test
    @DisplayName("Archive forgée : mémoire et tours négatifs, énormes ou proches de Integer.MAX_VALUE, refusés avant le calcul")
    void forgedNumbers() {
        int memory = ByteBuffer.wrap(archive).getInt(8);
        int iterations = ByteBuffer.wrap(archive).getInt(12);
        for (int forged : new int[] {Integer.MIN_VALUE, -1, 0, 1, 1 << 30, Integer.MAX_VALUE - 1, Integer.MAX_VALUE}) {
            refusedAtOnce(with(8, forged), "mémoire " + forged);
            refusedAtOnce(with(12, forged), "tours " + forged);
        }
        for (int step : new int[] {-1, 1}) {
            refusedAtOnce(with(8, memory + step), "mémoire voisine");
            refusedAtOnce(with(12, iterations + step), "tours voisins");
        }
        for (int forged : new int[] {-128, -1, 0, 2, 127}) {
            byte[] changed = archive.clone();
            changed[16] = (byte) forged;
            refusedAtOnce(changed, "parallélisme " + forged);
        }
    }

    @Test
    @DisplayName("Version inconnue ou autre fichier : refus avant le calcul")
    void unknownVersion() {
        for (String magic : new String[] {"MIT-KEK0", "MIT-KEK2", "MIT-KEK\0", "mit-kek1", "MIT-W-v1"}) {
            byte[] changed = archive.clone();
            System.arraycopy(magic.getBytes(StandardCharsets.US_ASCII), 0, changed, 0, 8);
            refusedAtOnce(changed, magic);
        }
    }

    @Test
    @DisplayName("Longueur du fichier : tronqué sous une KEK ou plus grand que le maximum, refus avant le calcul")
    void fileLength() {
        int smallest = 33 + 12 + 2 + 34 + 16;
        for (int length = 0; length < smallest; length++) {
            refusedAtOnce(java.util.Arrays.copyOf(archive, length), "longueur " + length);
        }
        refusedAtOnce(java.util.Arrays.copyOf(archive, KekArchive.MAX_BYTES + 1), "trop grand");
        // Assez long pour une KEK, mais tronqué : l'étiquette ne correspond plus.
        for (int length : new int[] {smallest, archive.length - 34, archive.length - 16, archive.length - 1}) {
            refusal(java.util.Arrays.copyOf(archive, length), passphrase);
        }
    }

    @Test
    @DisplayName("Étiquette GCM : chacun de ses bords modifié, ou mise à zéro, refus")
    void forgedTag() {
        String expected = refusal(null, passphrase);
        for (int back : new int[] {16, 9, 1}) {
            byte[] changed = archive.clone();
            changed[changed.length - back] ^= (byte) 0x80;
            assertEquals(expected, refusal(changed, passphrase));
        }
        byte[] zeroed = archive.clone();
        java.util.Arrays.fill(zeroed, zeroed.length - 16, zeroed.length, (byte) 0);
        assertEquals(expected, refusal(zeroed, passphrase));
    }

    /** Texte clair d'une archive : compteur annoncé, puis une entrée par kid. */
    private static byte[] plain(int count, int... kids) {
        ByteBuffer out = ByteBuffer.allocate(2 + kids.length * 34).putShort((short) count);
        for (int kid : kids) {
            out.putShort((short) kid).put(AesGcm.generateKey().getEncoded());
        }
        return out.array();
    }

    @Test
    @DisplayName("Compteur menteur, kid répété ou en désordre, dans une archive bien scellée : refus")
    void forgedCount() {
        assertEquals(2, KekArchive.open(KekArchive.sealPlain(plain(2, 0, 65_535), passphrase), passphrase).size());
        String expected = refusal(null, passphrase);
        for (byte[] forged : new byte[][] {plain(0, 1), plain(1, 1, 2), plain(3, 1, 2), plain(32_768, 1),
                plain(65_535, 1), plain(2, 7, 7), plain(2, 8, 7)}) {
            assertEquals(expected, refusal(KekArchive.sealPlain(forged, passphrase), passphrase));
        }
    }

    @Test
    @DisplayName("Export : plus de KEK que le compteur ne peut en dire, refus au lieu d'un compteur faux")
    void tooManyKeks() {
        SecretKey kek = AesGcm.generateKey();
        Map<Integer, SecretKey> all = new java.util.HashMap<>();
        for (int kid = 0; kid <= 65_535; kid++) {
            all.put(kid, kek);
        }
        assertThrows(IllegalArgumentException.class, () -> KekArchive.seal(all, passphrase));
        all.remove(0);
        byte[] largest = KekArchive.seal(all, passphrase);
        assertEquals(KekArchive.MAX_BYTES, largest.length);
        assertEquals(65_535, KekArchive.open(largest, passphrase).size());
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
