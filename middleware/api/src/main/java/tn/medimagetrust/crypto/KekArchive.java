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
 * <p>L'archive est un fichier non fiable à la restauration. Chaque nombre lu est borné avant de servir à un calcul ou à
 * une allocation ; hors bornes : refus. Phrase fausse et fichier modifié donnent le même refus.</p>
 */
public final class KekArchive {

    /** Longueur minimale de la phrase de passe, en points de code : l'archive peut être attaquée hors ligne. */
    public static final int MIN_PASSPHRASE = 20;
    /** Longueur maximale de la phrase de passe, en points de code. */
    public static final int MAX_PASSPHRASE = 256;
    /** Nombre maximal de KEK : le compteur tient sur 2 octets. */
    public static final int MAX_KEKS = 65_535;
    /** Taille maximale d'une archive. */
    public static final int MAX_BYTES = 33 + 12 + 2 + MAX_KEKS * 34 + 16;

    private static final byte[] MAGIC = "MIT-KEK1".getBytes(StandardCharsets.US_ASCII);
    private static final int MEMORY_KIB = 262_144;
    private static final int ITERATIONS = 3;
    private static final int PARALLELISM = 1;
    private static final int SALT_BYTES = 16;
    private static final int HEADER_BYTES = MAGIC.length + 4 + 4 + 1 + SALT_BYTES;
    private static final int KEK_BYTES = KeyDerivation.KEY_BYTES;
    private static final int ENTRY_BYTES = Kid.BYTES + KEK_BYTES;
    private static final int GCM_BYTES = 12 + 16;
    private static final int MIN_BYTES = HEADER_BYTES + GCM_BYTES + 2 + ENTRY_BYTES;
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
        if (keks.isEmpty() || keks.size() > MAX_KEKS || !acceptable(passphrase)) {
            throw new IllegalArgumentException("Archive refusée : nombre de KEK ou longueur de la phrase de passe hors bornes");
        }
        ByteBuffer plain = ByteBuffer.allocate(Math.addExact(2, Math.multiplyExact(keks.size(), ENTRY_BYTES)));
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
            return sealPlain(plain.array(), passphrase);
        } finally {
            Arrays.fill(plain.array(), (byte) 0);
        }
    }

    /** Chiffre un texte clair déjà formé (tests du format : compteur ou entrées fabriqués). */
    static byte[] sealPlain(byte[] plain, char[] passphrase) {
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] header = ByteBuffer.allocate(HEADER_BYTES).put(MAGIC).putInt(MEMORY_KIB).putInt(ITERATIONS)
                .put((byte) PARALLELISM).put(salt).array();
        byte[] sealed = AesGcm.encrypt(key(passphrase, salt, MEMORY_KIB, ITERATIONS, PARALLELISM), plain, header);
        return ByteBuffer.allocate(Math.addExact(HEADER_BYTES, sealed.length)).put(header).put(sealed).array();
    }

    /**
     * Déchiffre une archive.
     *
     * @throws IllegalArgumentException toute anomalie, avec le même message
     */
    public static SortedMap<Integer, SecretKey> open(byte[] archive, char[] passphrase) {
        byte[] plain = null;
        try {
            if (archive == null || !acceptable(passphrase)) {
                throw refused();
            }
            bounded(archive.length, MIN_BYTES, MAX_BYTES);
            if (!Arrays.equals(archive, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
                throw refused(); // autre fichier, ou version inconnue
            }
            // Ces trois nombres fixent la mémoire et la durée d'Argon2id, avant toute authentification : seules les valeurs
            // que cette version écrit sont acceptées.
            ByteBuffer in = ByteBuffer.wrap(archive, MAGIC.length, HEADER_BYTES - MAGIC.length);
            int memory = bounded(in.getInt(), MEMORY_KIB, MEMORY_KIB);
            int iterations = bounded(in.getInt(), ITERATIONS, ITERATIONS);
            int parallelism = bounded(in.get(), PARALLELISM, PARALLELISM);
            byte[] salt = new byte[SALT_BYTES];
            in.get(salt);
            byte[] header = Arrays.copyOf(archive, HEADER_BYTES);
            plain = AesGcm.decrypt(key(passphrase, salt, memory, iterations, parallelism),
                    Arrays.copyOfRange(archive, HEADER_BYTES, archive.length), header);
            ByteBuffer out = ByteBuffer.wrap(plain);
            int count = bounded(Short.toUnsignedInt(out.getShort()), 1, MAX_KEKS);
            if (out.remaining() != Math.multiplyExact(count, ENTRY_BYTES)) {
                throw refused();
            }
            SortedMap<Integer, SecretKey> keks = new TreeMap<>();
            byte[] kek = new byte[KEK_BYTES];
            int previous = Kid.MIN - 1;
            for (int i = 0; i < count; i++) {
                int kid = bounded(Short.toUnsignedInt(out.getShort()), Math.addExact(previous, 1), Kid.MAX); // croissants
                out.get(kek);
                keks.put(kid, new SecretKeySpec(kek, "HKDF-SHA256"));
                previous = kid;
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

    /** Nombre lu dans le fichier, rendu seulement s'il est entre {@code min} et {@code max}, bornes comprises. */
    private static int bounded(int read, int min, int max) {
        if (read < min || read > max) {
            throw refused();
        }
        return read;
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
