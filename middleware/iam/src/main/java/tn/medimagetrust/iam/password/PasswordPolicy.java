package tn.medimagetrust.iam.password;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Chaîne serveur d'un mot de passe (OWASP Password Storage, NIST SP 800-63B §3.1.1.2) : le serveur reçoit le mot de
 * passe (protégé par TLS) et applique lui-même toute la politique, sans rien attendre du client.
 *
 * <pre>
 *   mot de passe → NFKC → longueur 12 à 128 points de code (refus avant tout calcul)
 *                → liste des mots de passe courants (NCSC) → mots du service → Argon2id ({@link PasswordHasher})
 * </pre>
 *
 * <p>Aucune règle de composition. La longueur est contrôlée avant toute normalisation coûteuse : une saisie de plus de
 * {@link #MAX_RAW_CHARS} unités UTF-16 est refusée sans même être normalisée (aucune forme NFKC de moins de 128 points
 * de code ne peut en venir) ; l'entrée d'Argon2id, {@code UTF-8(NFKC(mot de passe))}, fait donc au plus
 * {@link PasswordHasher#MAX_INPUT_BYTES} octets.</p>
 *
 * <p><b>Liste des mots de passe courants.</b> Le dépôt ne contient aucun mot de passe en clair : la liste NCSC est
 * stockée en condensats ({@code common-passwords.sha3-224.txt}, un condensat par entrée, triés, sans doublon ; source,
 * SHA-256 de la liste source et licence en tête), produits par {@code scripts/dev/CommonPasswordDigests.java} avec
 * {@link #listDigest}, la fonction même qu'utilise {@link #isCommon}. Toutes les entrées de la liste y sont, quelle que
 * soit leur longueur. Les condensats sont chargés dans un seul tableau d'octets trié (28 octets par entrée) et cherchés
 * par dichotomie : ni chaîne par entrée, ni table de hachage.</p>
 */
public final class PasswordPolicy {

    /** Longueur minimale, en points de code, après NFKC (dossier v2.6 : 12 caractères au moins). */
    public static final int MIN_LENGTH = 12;
    /** Longueur maximale, en points de code, après NFKC. */
    public static final int MAX_LENGTH = 128;
    /**
     * Borne de la saisie brute, en unités UTF-16, contrôlée avant la normalisation : NFKC compose au plus 4 points
     * de code en un (grec polytonique ; syllabes hangûl : 3), et un point de code tient en 2 unités UTF-16. Une saisie
     * plus longue ne peut donc pas donner 128 points de code ou moins : refusée sans être normalisée.
     */
    public static final int MAX_RAW_CHARS = MAX_LENGTH * 4 * 2;

    /** Taille d'un condensat de la liste (SHA3-224). */
    public static final int DIGEST_BYTES = 28;

    /** Motif de refus, sans la valeur refusée. */
    public enum Refusal {
        TOO_SHORT, TOO_LONG, COMMON, CONTEXT_WORD
    }

    /** Mot de passe refusé par la politique ({@link #hashNew}) ; le message ne contient jamais la valeur. */
    public static final class RefusedException extends Exception {
        private static final long serialVersionUID = 1L;
        private final transient Refusal refusal;

        RefusedException(Refusal refusal) {
            super("Mot de passe refusé : " + refusal);
            this.refusal = refusal;
        }

        /** Motif du refus. */
        public Refusal refusal() {
            return refusal;
        }
    }

    /**
     * Mots propres au service (NIST SP 800-63B §3.1.1.2 : « context-specific words, such as the name of the
     * service »), refusés partout dans le mot de passe, sans tenir compte de la casse. Ce ne sont pas des mots de passe :
     * seulement le nom du produit. Une liste publiée (NCSC) ne les contient pas.
     */
    static final List<String> CONTEXT_WORDS = List.of("medimage", "imagetrust");

    static final String RESOURCE = "common-passwords.sha3-224.txt";
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{56}");

    /** Condensats concaténés, triés par ordre non signé, sans doublon. */
    private final byte[] sorted;

    private PasswordPolicy(byte[] sorted) {
        this.sorted = sorted;
    }

    /** Politique sur des entrées de liste données en clair (tests) : même calcul que l'outil. */
    static PasswordPolicy ofEntries(List<String> entries) {
        return new PasswordPolicy(sortedUnique(entries.stream().map(PasswordPolicy::listDigest).toList()));
    }

    /** Normalisation Unicode NFKC (même forme pour « ﬁ » et « fi », pleine chasse et demi-chasse). */
    public static String normalize(CharSequence password) {
        return Normalizer.normalize(password, Normalizer.Form.NFKC);
    }

    /**
     * Repli de casse pour la liste : {@code NFKC(minuscules(majuscules(NFKC(s))))}, {@link Locale#ROOT}. Passer par
     * les majuscules rapproche les formes que la seule mise en minuscules laisse distinctes (« Straße » et
     * « STRASSE » donnent « strasse ») ; la dernière NFKC rend une forme normalisée.
     */
    public static String fold(CharSequence s) {
        return normalize(normalize(s).toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT));
    }

    /**
     * Condensat d'une entrée de la liste : {@code SHA3-224(UTF-8(fold(entrée)))}, sans aucun filtre de longueur.
     * Seule implémentation : l'outil {@code scripts/dev/CommonPasswordDigests.java} et {@link #isCommon} l'appellent
     * tous deux. SHA3-224 vient de la JCA.
     */
    public static byte[] listDigest(CharSequence entry) {
        ByteBuffer utf8 = StandardCharsets.UTF_8.encode(fold(entry));
        byte[] bytes = new byte[utf8.remaining()];
        utf8.get(bytes);
        try {
            return sha3_224(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            if (utf8.hasArray()) {
                Arrays.fill(utf8.array(), (byte) 0);
            }
        }
    }

    /** SHA3-224 (JCA). */
    static byte[] sha3_224(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA3-224").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA3-224 indisponible");
        }
    }

    /** Condensats triés par ordre non signé (l'ordre des chaînes hexadécimales minuscules), doublons retirés. */
    public static byte[] sortedUnique(List<byte[]> digests) {
        byte[][] all = digests.toArray(new byte[0][]);
        Arrays.sort(all, Arrays::compareUnsigned);
        ByteArrayOutputStream out = new ByteArrayOutputStream(all.length * DIGEST_BYTES);
        byte[] previous = null;
        for (byte[] d : all) {
            if (d.length != DIGEST_BYTES) {
                throw new IllegalArgumentException("Condensat de liste invalide");
            }
            if (previous == null || !Arrays.equals(previous, d)) {
                out.writeBytes(d);
            }
            previous = d;
        }
        return out.toByteArray();
    }

    /**
     * Condensats du fichier de ressources. Absent, vide, mal formé, non trié ou avec doublon : exception (échec fermé
     * au démarrage ; la dichotomie suppose l'ordre strict).
     */
    public static PasswordPolicy load() {
        try (InputStream in = PasswordPolicy.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Liste des mots de passe courants absente");
            }
            return read(in);
        } catch (IOException e) {
            throw new IllegalStateException("Liste des mots de passe courants illisible");
        }
    }

    /** Lecture d'une liste au format de l'outil ; mêmes refus que {@link #load}. */
    static PasswordPolicy read(InputStream in) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream(1 << 22);
            HexFormat hex = HexFormat.of();
            byte[] previous = null;
            try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    String s = line.strip();
                    if (s.isEmpty() || s.startsWith("#")) {
                        continue;
                    }
                    if (!DIGEST.matcher(s).matches()) {
                        throw new IllegalStateException("Liste des mots de passe courants mal formée");
                    }
                    byte[] d = hex.parseHex(s);
                    if (previous != null && Arrays.compareUnsigned(previous, d) >= 0) {
                        throw new IllegalStateException("Liste des mots de passe courants non triée");
                    }
                    out.writeBytes(d);
                    previous = d;
                }
            }
            if (out.size() == 0) {
                throw new IllegalStateException("Liste des mots de passe courants vide");
            }
            return new PasswordPolicy(out.toByteArray());
        } catch (IOException e) {
            throw new IllegalStateException("Liste des mots de passe courants illisible");
        }
    }

    /** Nombre de condensats chargés. */
    public int size() {
        return sorted.length / DIGEST_BYTES;
    }

    /**
     * Contrôle de longueur seul, avant tout calcul : saisie brute bornée, puis points de code après NFKC.
     *
     * @return motif de refus ({@code TOO_SHORT} ou {@code TOO_LONG}), ou {@code null}
     */
    public static Refusal lengthRefusal(CharSequence password) {
        if (password == null) {
            return Refusal.TOO_SHORT;
        }
        if (password.length() > MAX_RAW_CHARS) {
            return Refusal.TOO_LONG;
        }
        String n = normalize(password);
        int length = n.codePointCount(0, n.length());
        if (length < MIN_LENGTH) {
            return Refusal.TOO_SHORT;
        }
        return length > MAX_LENGTH ? Refusal.TOO_LONG : null;
    }

    /**
     * Entrée d'Argon2id d'un mot de passe saisi : {@code UTF-8(NFKC(mot de passe))}, ou {@code null} si la longueur
     * est hors de 12 à 128 (refus sans calcul). Sert à la connexion, qui ne refait pas les contrôles de liste : un mot
     * de passe stocké les a passés à sa création.
     */
    public static byte[] hashInput(CharSequence password) {
        if (lengthRefusal(password) != null) {
            return null;
        }
        ByteBuffer utf8 = StandardCharsets.UTF_8.encode(normalize(password));
        byte[] bytes = new byte[utf8.remaining()];
        utf8.get(bytes);
        if (utf8.hasArray()) {
            Arrays.fill(utf8.array(), (byte) 0);
        }
        return bytes;
    }

    /**
     * Contrôle complet d'un nouveau mot de passe, dans l'ordre de la chaîne : longueur (avant tout calcul), liste,
     * mots du service.
     *
     * @return motif de refus, ou {@code null} si le mot de passe est accepté
     */
    public Refusal check(CharSequence password) {
        Refusal length = lengthRefusal(password);
        if (length != null) {
            return length;
        }
        if (isCommon(password)) {
            return Refusal.COMMON;
        }
        String folded = fold(password);
        for (String word : CONTEXT_WORDS) {
            if (folded.contains(word)) {
                return Refusal.CONTEXT_WORD;
            }
        }
        return null;
    }

    /** {@link #check}, puis Argon2id : PHC d'un nouveau mot de passe. Refus : aucun calcul Argon2id. */
    public String hashNew(char[] password, PasswordHasher hasher) throws RefusedException {
        Objects.requireNonNull(hasher, "hasher");
        CharBuffer p = password == null ? null : CharBuffer.wrap(password);
        Refusal refusal = check(p);
        if (refusal != null) {
            throw new RefusedException(refusal);
        }
        byte[] input = hashInput(p);
        try {
            return hasher.hash(input);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Vrai si le mot de passe figure dans la liste (au repli de casse près, {@link #fold}), quelle que soit sa
     * longueur. Ne
     * borne pas l'entrée : à appeler après {@link #lengthRefusal}, comme le fait {@link #check}.
     */
    public boolean isCommon(CharSequence password) {
        byte[] d = listDigest(password);
        int low = 0;
        int high = size() - 1;
        while (low <= high) {
            int mid = (low + high) >>> 1;
            int from = mid * DIGEST_BYTES;
            int c = Arrays.compareUnsigned(sorted, from, from + DIGEST_BYTES, d, 0, DIGEST_BYTES);
            if (c == 0) {
                return true;
            }
            if (c < 0) {
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        return false;
    }
}
