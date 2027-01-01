package tn.medimagetrust.iam.password;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Dernier étage de la chaîne serveur ({@link PasswordPolicy}) : Argon2id (Bouncy Castle) sur
 * {@code UTF-8(NFKC(mot de passe))}, stocké au format PHC {@code $argon2id$v=19$m=…,t=…,p=…$sel$hash}.
 *
 * <p>Paramètres : ceux du dossier v2.6 (§8.2, SEC02), qui sont aussi le profil OWASP : {@code m = 19 456 Kio
 * (19 Mio), t = 2, p = 1}, sel de 16 octets ({@link SecureRandom}), condensat de 32 octets. Comparaison en temps
 * constant ({@link MessageDigest#isEqual}). L'entrée fait de 1 à {@link #MAX_INPUT_BYTES} octets (128 points de code
 * UTF-8 au plus) : toute autre taille est refusée avant le calcul. Un condensat stocké avec des paramètres plus faibles que les paramètres
 * courants est signalé ({@link Verification#needsRehash()}) et recalculé à la connexion réussie.</p>
 *
 * <p>Compte inconnu : {@link #dummyVerify} calcule Argon2id avec les paramètres courants sur une entrée factice,
 * pour un temps de réponse comparable (aucune énumération de comptes).</p>
 */
public final class PasswordHasher {

    /** Paramètres Argon2id : mémoire en Kio, itérations, parallélisme. */
    public record Params(int memoryKiB, int iterations, int parallelism) {
        /** Dossier v2.6 §8.2 et profil OWASP : m = 19 456 Kio, t = 2, p = 1. */
        public static final Params SPECIFICATION = new Params(19_456, 2, 1);

        public Params {
            if (memoryKiB < 8 * parallelism || memoryKiB > 4_194_304 || iterations < 1 || iterations > 99
                    || parallelism < 1 || parallelism > 99) {
                throw new IllegalArgumentException("Paramètres Argon2id invalides");
            }
        }

        /** Vrai si ces paramètres sont plus faibles que {@code current} (mémoire ou itérations inférieures). */
        boolean weakerThan(Params current) {
            return memoryKiB < current.memoryKiB || iterations < current.iterations;
        }
    }

    /** Résultat d'une vérification. */
    public record Verification(boolean matches, boolean needsRehash) {
    }

    /** Taille du sel. */
    public static final int SALT_BYTES = 16;
    /** Taille du condensat Argon2id. */
    public static final int HASH_BYTES = 32;
    /** Taille maximale de l'entrée : 128 points de code de 4 octets UTF-8 au plus. */
    public static final int MAX_INPUT_BYTES = PasswordPolicy.MAX_LENGTH * 4;
    private static final int DUMMY_BYTES = 16;

    private static final Pattern PHC = Pattern.compile(
            "\\$argon2id\\$v=19\\$m=([1-9][0-9]{3,6}),t=([1-9][0-9]?),p=([1-9][0-9]?)"
                    + "\\$([A-Za-z0-9+/]{22})\\$([A-Za-z0-9+/]{43})");
    private static final Base64.Encoder B64 = Base64.getEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getDecoder();

    private final Params current;
    private final SecureRandom random;
    private final String dummyPhc;
    private final byte[] dummyInput;
    private final AtomicLong computations = new AtomicLong();

    public PasswordHasher(Params current, SecureRandom random) {
        this.current = Objects.requireNonNull(current, "params");
        this.random = Objects.requireNonNull(random, "aléa");
        this.dummyInput = new byte[DUMMY_BYTES];
        random.nextBytes(dummyInput);
        this.dummyPhc = hash(dummyInput);
        computations.set(0);
    }

    /** Paramètres de la spécification, aléa par défaut. */
    public static PasswordHasher specification() {
        return new PasswordHasher(Params.SPECIFICATION, new SecureRandom());
    }

    /** Paramètres courants. */
    public Params params() {
        return current;
    }

    /**
     * Nombre de calculs Argon2id faits par cet objet depuis sa construction (vérifications factices comprises) :
     * permet de prouver qu'un refus de longueur n'en déclenche aucun. <b>Lu par les tests seulement</b> : aucun code de
     * production ne le lit, il n'a aucun effet sur une décision ; compteur propre à l'objet (pas un état de session ni
     * de connexion), sans conséquence quand plusieurs instances d'iam tournent.
     */
    public long computations() {
        return computations.get();
    }

    /** PHC d'une entrée ({@link PasswordPolicy#hashInput}, ou octets d'un code de secours), avec un sel neuf. */
    public String hash(byte[] input) {
        requireInput(input);
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        byte[] out = compute(input, salt, current, HASH_BYTES);
        try {
            return "$argon2id$v=19$m=" + current.memoryKiB() + ",t=" + current.iterations() + ",p="
                    + current.parallelism() + "$" + B64.encodeToString(salt) + "$" + B64.encodeToString(out);
        } finally {
            Arrays.fill(out, (byte) 0);
        }
    }

    /**
     * Vérifie une entrée contre un PHC stocké. Un PHC mal formé ne correspond jamais (échec fermé), au même coût.
     */
    public Verification verify(byte[] input, String phc) {
        requireInput(input);
        Matcher m = phc == null ? null : PHC.matcher(phc);
        if (m == null || !m.matches()) {
            dummyVerify();
            return new Verification(false, false);
        }
        Params stored;
        try {
            stored = new Params(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)),
                    Integer.parseInt(m.group(3)));
        } catch (IllegalArgumentException e) {
            dummyVerify();
            return new Verification(false, false);
        }
        byte[] salt = B64D.decode(m.group(4));
        byte[] expected = B64D.decode(m.group(5));
        byte[] actual = compute(input, salt, stored, expected.length);
        try {
            boolean ok = MessageDigest.isEqual(actual, expected);
            return new Verification(ok, ok && stored.weakerThan(current));
        } finally {
            Arrays.fill(actual, (byte) 0);
        }
    }

    /**
     * Argon2id sur une entrée factice, avec les paramètres courants : même coût qu'une vérification réelle (le coût
     * d'Argon2id ne dépend pas de la taille de l'entrée, hachée une fois par BLAKE2b).
     */
    public void dummyVerify() {
        Matcher m = PHC.matcher(dummyPhc);
        if (!m.matches()) {
            throw new IllegalStateException("Condensat factice invalide");
        }
        byte[] actual = compute(dummyInput, B64D.decode(m.group(4)), current, HASH_BYTES);
        MessageDigest.isEqual(actual, B64D.decode(m.group(5)));
        Arrays.fill(actual, (byte) 0);
    }

    private byte[] compute(byte[] input, byte[] salt, Params p, int length) {
        computations.incrementAndGet();
        return argon2id(input, salt, p, null, null, length);
    }

    /**
     * Argon2id version 0x13 (Bouncy Castle), avec secret et données associées facultatifs (vecteurs RFC 9106).
     */
    static byte[] argon2id(byte[] password, byte[] salt, Params p, byte[] secret, byte[] additional, int length) {
        Argon2Parameters.Builder b = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(p.memoryKiB())
                .withIterations(p.iterations())
                .withParallelism(p.parallelism())
                .withSalt(salt);
        if (secret != null) {
            b.withSecret(secret);
        }
        if (additional != null) {
            b.withAdditional(additional);
        }
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(b.build());
        byte[] out = new byte[length];
        generator.generateBytes(password, out);
        return out;
    }

    private static void requireInput(byte[] input) {
        if (input == null || input.length == 0 || input.length > MAX_INPUT_BYTES) {
            throw new IllegalArgumentException("Entrée de mot de passe invalide");
        }
    }
}
