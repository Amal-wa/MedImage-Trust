package tn.medimagetrust.common.security;

import jakarta.ws.rs.core.NewCookie;
import tn.medimagetrust.common.token.Base64Url;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.regex.Pattern;

/**
 * Empreinte anti-vol de jeton (token sidejacking, OWASP) : à l'émission, iam tire 32 octets aléatoires, les envoie dans
 * le cookie {@value #NAME} ({@code HttpOnly; Secure; SameSite=Strict; Path=/; Domain=<domaine>}) et place dans le
 * jeton {@code fph = base64url(SHA-256(valeur du cookie))}. Un jeton volé (script, journal, proxy) est inutilisable
 * sans le cookie, que le script ne peut pas lire.
 *
 * <p>iam ({@code iam.<domaine>}) et api ({@code api.<domaine>}) sont deux hôtes distincts (dossier v2.6, §7.1) : le
 * cookie, posé par iam, porte {@code Domain=<domaine>} pour atteindre api. {@code SameSite=Strict} reste valable : les
 * deux hôtes font partie du même site.</p>
 *
 * <pre>
 * valeur du cookie = base64url(32 octets SecureRandom)        (43 caractères)
 * fph              = base64url(SHA-256(octets ASCII de la valeur du cookie))
 * </pre>
 */
public final class FingerprintCookie {

    /** Nom du cookie ; le préfixe {@code __Secure-} impose {@code Secure} au navigateur. */
    public static final String NAME = "__Secure-Fgp";

    /** Nombre d'octets aléatoires. */
    static final int RANDOM_BYTES = 32;

    private static final SecureRandom RANDOM = new SecureRandom();

    /** Nom de domaine sans point initial : étiquettes en minuscules, au moins deux. */
    private static final Pattern DOMAIN =
            Pattern.compile("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");

    private FingerprintCookie() {
    }

    /**
     * Valeur du cookie et condensat à placer dans le jeton.
     *
     * @param cookieValue valeur du cookie (secrète)
     * @param hash        valeur de la revendication {@code fph}
     */
    public record Fingerprint(String cookieValue, String hash) {
        /** Ne révèle pas la valeur du cookie. */
        @Override
        public String toString() {
            return "Fingerprint[" + hash + "]";
        }
    }

    /** Nouvelle empreinte. */
    public static Fingerprint generate() {
        byte[] random = new byte[RANDOM_BYTES];
        RANDOM.nextBytes(random);
        String value = Base64Url.encode(random);
        return new Fingerprint(value, hash(value));
    }

    /** {@code base64url(SHA-256(valeur))}. */
    public static String hash(String cookieValue) {
        return Base64Url.encode(digest(cookieValue));
    }

    /**
     * Cookie {@code __Secure-Fgp} : HttpOnly, Secure, SameSite=Strict, Path=/, Domain={@code domain}, cookie de session
     * (sans Max-Age).
     *
     * @param domain domaine commun à iam et api (par exemple {@code medimage-trust.dev}), sans point initial
     * @throws IllegalArgumentException si le domaine est absent ou mal formé
     */
    public static NewCookie cookie(String cookieValue, String domain) {
        return builder(domain).value(cookieValue).build();
    }

    /** Effacement du cookie (déconnexion) : mêmes attributs, dont {@code Domain}, et {@code Max-Age=0}. */
    public static NewCookie cleared(String domain) {
        return builder(domain).value("").maxAge(0).build();
    }

    /** Vrai si {@code domain} est un nom de domaine utilisable dans l'attribut {@code Domain} (sans point initial). */
    public static boolean isValidDomain(String domain) {
        return domain != null && domain.length() <= 253 && DOMAIN.matcher(domain).matches();
    }

    private static NewCookie.Builder builder(String domain) {
        if (!isValidDomain(domain)) {
            throw new IllegalArgumentException("domaine du cookie d'empreinte absent ou invalide");
        }
        return new NewCookie.Builder(NAME)
                .path("/")
                .domain(domain)
                .secure(true)
                .httpOnly(true)
                .sameSite(NewCookie.SameSite.STRICT);
    }

    /**
     * Compare, en temps constant, le condensat de la valeur du cookie à {@code fph}.
     *
     * @return faux si l'un est absent ou mal formé, ou s'ils diffèrent
     */
    public static boolean matches(String cookieValue, String fph) {
        if (cookieValue == null || cookieValue.isEmpty() || fph == null) {
            return false;
        }
        byte[] expected;
        try {
            expected = Base64Url.decode(fph);
        } catch (IllegalArgumentException e) {
            return false;
        }
        return MessageDigest.isEqual(digest(cookieValue), expected);
    }

    private static byte[] digest(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible", e);
        }
    }
}
