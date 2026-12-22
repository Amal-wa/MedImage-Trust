package tn.medimagetrust.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * Archive chiffrée des KEK, à garder hors ligne et hors du serveur. Sans elle, la perte du serveur rend tous les
 * fichiers chiffrés illisibles et toutes les copies émises invérifiables.
 *
 * <p>Format : {@code en-tête(33) ‖ nonce(12) ‖ chiffré ‖ étiquette(16)}, avec
 * {@code en-tête = "MIT-KEK1"(8) ‖ mémoire en Kio(4) ‖ itérations(4) ‖ parallélisme(1) ‖ sel(16)}. L'en-tête est
 * l'AAD : aucun paramètre ne change sans refus. Clé AES-256-GCM = Argon2id (phrase de passe en NFKC, sel). Texte
 * clair : {@code nombre(2) ‖ (kid(2) ‖ KEK(32))…}, kid croissants.</p>
 *
 * <p>Phrase fausse et fichier modifié donnent le même refus. Les paramètres lus sont bornés avant tout calcul.</p>
 */
public final class KekArchive {

    /** Longueur minimale de la phrase de passe, en points de code : l'archive peut être attaquée hors ligne. */
    public static final int MIN_PASSPHRASE = 20;
    /** Longueur maximale de la phrase de passe, en points de code. */
    public static final int MAX_PASSPHRASE = 256;
    /** Taille maximale d'une archive : 65 536 kid au plus. */
    public static final int MAX_BYTES = 33 + 12 + 2 + 65_536 * 34 + 16;

    private static final byte[] MAGIC = "MIT-KEK1".getBytes(StandardCharsets.US_ASCII);
    private static final int MEMORY_KIB = 262_144;
    private static final int ITERATIONS = 3;
    private static final int PARALLELISM = 1;
    private static final int SALT_BYTES = 16;
    private static final int HEADER_BYTES = MAGIC.length + 4 + 4 + 1 + SALT_BYTES;
    private static final int KEK_BYTES = KeyDerivation.KEY_BYTES;
    private static final int ENTRY_BYTES = Kid.BYTES + KEK_BYTES;
    private static final int GCM_BYTES = 12 + 16;
    private static final SecureRandom RANDOM = new SecureRandom();

    private KekArchive() {
    }

    /** Vrai si la phrase de passe a une longueur acceptée. */
    public static boolean acceptable(char[] passphrase) {
        int points = passphrase == null ? 0 : Character.codePointCount(passphrase, 0, passphrase.length);
        return points >= MIN_PASSPHRASE && points <= MAX_PASSPHRASE;
    }

    /**
     * Chiffre les KEK.
     *
     * @throws IllegalArgumentException aucune KEK, KEK ou phrase de passe de mauvaise longueur
     */
    public static byte[] seal(Map<Integer, SecretKey> keks, char[] passphrase) {
        if (keks.isEmpty() || !acceptable(passphrase)) {
            throw new IllegalArgumentException("Archive refusée : KEK ou phrase de passe absente ou trop courte");
        }
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] header = ByteBuffer.allocate(HEADER_BYTES).put(MAGIC).putInt(MEMORY_KIB).putInt(ITERATIONS)
                .put((byte) PARALLELISM).put(salt).array();
        ByteBuffer plain = ByteBuffer.allocate(2 + keks.size() * ENTRY_BYTES);
        try {
            plain.putShort((short) keks.size());
            for (Map.Entry<Integer, SecretKey> e : new TreeMap<>(keks).entrySet()) {
                byte[] kek = e.getValue().getEncoded();
                if (kek == null || kek.length != KEK_BYTES) {
                    throw new IllegalArgumentException("KEK de 32 octets requise");
                }
                plain.put(Kid.toBytes(e.getKey())).put(kek);
                Arrays.fill(kek, (byte) 0);
            }
            byte[] sealed = AesGcm.encrypt(key(passphrase, salt, MEMORY_KIB, ITERATIONS, PARALLELISM), plain.array(),
                    header);
            return ByteBuffer.allocate(HEADER_BYTES + sealed.length).put(header).put(sealed).array();
        } finally {
            Arrays.fill(plain.array(), (byte) 0);
        }
    }

    /**
     * Déchiffre une archive.
     *
     * @throws IllegalArgumentException toute anomalie, avec le même message
     */
    public static SortedMap<Integer, SecretKey> open(byte[] archive, char[] passphrase) {
        byte[] plain = null;
        try {
            if (archive == null || archive.length < HEADER_BYTES + GCM_BYTES + 2 + ENTRY_BYTES
                    || archive.length > MAX_BYTES || !acceptable(passphrase)) {
                throw refused();
            }
            byte[] header = Arrays.copyOf(archive, HEADER_BYTES);
            ByteBuffer in = ByteBuffer.wrap(header);
            byte[] magic = new byte[MAGIC.length];
            in.get(magic);
            int memory = in.getInt();
            int iterations = in.getInt();
            int parallelism = in.get();
            byte[] salt = new byte[SALT_BYTES];
            in.get(salt);
            // Bornes : ni archive affaiblie, ni calcul sans fin sur un fichier fabriqué.
            if (!Arrays.equals(MAGIC, magic) || memory < MEMORY_KIB || memory > 4 * MEMORY_KIB
                    || iterations < ITERATIONS || iterations > 10 || parallelism != PARALLELISM) {
                throw refused();
            }
            plain = AesGcm.decrypt(key(passphrase, salt, memory, iterations, parallelism),
                    Arrays.copyOfRange(archive, HEADER_BYTES, archive.length), header);
            ByteBuffer out = ByteBuffer.wrap(plain);
            int count = Short.toUnsignedInt(out.getShort());
            if (count == 0 || out.remaining() != count * ENTRY_BYTES) {
                throw refused();
            }
            SortedMap<Integer, SecretKey> keks = new TreeMap<>();
            byte[] kek = new byte[KEK_BYTES];
            for (int i = 0; i < count; i++) {
                int kid = Short.toUnsignedInt(out.getShort());
                out.get(kek);
                if (keks.put(kid, new SecretKeySpec(kek, "HKDF-SHA256")) != null) {
                    throw refused();
                }
            }
            Arrays.fill(kek, (byte) 0);
            return keks;
        } catch (RuntimeException e) {
            throw refused();
        } finally {
            if (plain != null) {
                Arrays.fill(plain, (byte) 0);
            }
        }
    }

    private static IllegalArgumentException refused() {
        return new IllegalArgumentException("Archive refusée : phrase de passe fausse ou fichier modifié");
    }

    private static SecretKey key(char[] passphrase, byte[] salt, int memory, int iterations, int parallelism) {
        ByteBuffer utf8 = StandardCharsets.UTF_8.encode(
                Normalizer.normalize(CharBuffer.wrap(passphrase), Normalizer.Form.NFKC));
        byte[] input = new byte[utf8.remaining()];
        utf8.get(input);
        byte[] out = new byte[KEK_BYTES];
        try {
            Argon2BytesGenerator argon2 = new Argon2BytesGenerator();
            argon2.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13).withMemoryAsKB(memory).withIterations(iterations)
                    .withParallelism(parallelism).withSalt(salt).build());
            argon2.generateBytes(input, out);
            return new SecretKeySpec(out, "AES");
        } finally {
            Arrays.fill(input, (byte) 0);
            Arrays.fill(utf8.array(), (byte) 0);
            Arrays.fill(out, (byte) 0);
        }
    }
}
