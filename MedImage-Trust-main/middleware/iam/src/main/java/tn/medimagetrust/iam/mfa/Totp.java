package tn.medimagetrust.iam.mfa;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.OptionalLong;
import java.util.regex.Pattern;

/**
 * TOTP (RFC 6238, sur HOTP RFC 4226) : HMAC-SHA-1 de la JCA, 6 chiffres, pas de 30 s depuis l'époque Unix, fenêtre de
 * ±1 pas, secret de 20 octets tiré par {@link SecureRandom}.
 *
 * <p><b>Anti-rejeu.</b> {@link #verify} reçoit le dernier pas accepté pour le compte et ne retient qu'un pas
 * strictement postérieur : un code déjà utilisé, ou d'un pas antérieur, est refusé. L'appelant enregistre le pas
 * retenu de façon atomique (mise à jour conditionnelle en base).</p>
 *
 * <p>Les trois pas de la fenêtre sont toujours calculés et comparés en temps constant, sans arrêt anticipé.</p>
 */
public final class Totp {

    /** Pas de temps. */
    public static final int STEP_SECONDS = 30;
    /** Nombre de chiffres. */
    public static final int DIGITS = 6;
    /** Taille du secret (RFC 4226 §4 : 160 bits recommandés). */
    public static final int SECRET_BYTES = 20;
    /** Fenêtre : pas acceptés de part et d'autre du pas courant. */
    public static final int WINDOW = 1;

    private static final String HMAC_SHA1 = "HmacSHA1";
    private static final Pattern CODE = Pattern.compile("[0-9]{6}");

    private Totp() {
    }

    /** Nouveau secret de 20 octets. */
    public static byte[] newSecret(SecureRandom random) {
        byte[] secret = new byte[SECRET_BYTES];
        random.nextBytes(secret);
        return secret;
    }

    /** Pas de temps d'un instant : {@code floor(t / 30 s)}. */
    public static long step(Instant t) {
        return Math.floorDiv(t.getEpochSecond(), STEP_SECONDS);
    }

    /** Code à 6 chiffres d'un pas (HMAC-SHA-1). */
    public static String code(byte[] secret, long step) {
        return code(secret, step, DIGITS, HMAC_SHA1);
    }

    /**
     * Code HOTP d'un compteur (RFC 4226 §5.3, troncature dynamique), pour un nombre de chiffres et un HMAC donnés.
     * Visible du package pour les vecteurs de la RFC 6238 (8 chiffres, SHA-1).
     */
    static String code(byte[] secret, long counter, int digits, String hmacAlgorithm) {
        byte[] hash;
        try {
            Mac mac = Mac.getInstance(hmacAlgorithm);
            mac.init(new SecretKeySpec(secret, hmacAlgorithm));
            byte[] msg = new byte[8];
            for (int i = 7; i >= 0; i--) {
                msg[i] = (byte) counter;
                counter >>>= 8;
            }
            hash = mac.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC indisponible");
        }
        int offset = hash[hash.length - 1] & 0x0f;
        int binary = ((hash[offset] & 0x7f) << 24) | ((hash[offset + 1] & 0xff) << 16)
                | ((hash[offset + 2] & 0xff) << 8) | (hash[offset + 3] & 0xff);
        int modulo = 1;
        for (int i = 0; i < digits; i++) {
            modulo *= 10;
        }
        String s = Integer.toString(binary % modulo);
        return "0".repeat(digits - s.length()) + s;
    }

    /**
     * Vérifie un code dans la fenêtre ±1 pas autour de {@code now}.
     *
     * @param lastAcceptedStep dernier pas déjà accepté pour ce compte (0 si aucun)
     * @return le pas retenu (le plus récent qui correspond, strictement postérieur à {@code lastAcceptedStep}),
     *         ou vide (code mal formé, faux, hors fenêtre, ou rejoué)
     */
    public static OptionalLong verify(byte[] secret, String code, Instant now, long lastAcceptedStep) {
        if (secret == null || secret.length != SECRET_BYTES || code == null || !CODE.matcher(code).matches()) {
            return OptionalLong.empty();
        }
        byte[] given = code.getBytes(StandardCharsets.US_ASCII);
        long current = step(now);
        long matched = -1;
        for (long s = current - WINDOW; s <= current + WINDOW; s++) {
            boolean equal = MessageDigest.isEqual(code(secret, s).getBytes(StandardCharsets.US_ASCII), given);
            if (equal && s > lastAcceptedStep) {
                matched = s;
            }
        }
        return matched < 0 ? OptionalLong.empty() : OptionalLong.of(matched);
    }

    /**
     * URI d'enrôlement {@code otpauth://totp/…} (format Key Uri de Google Authenticator) : émetteur, identifiant de
     * connexion, secret en base32, SHA1, 6 chiffres, 30 s. Renvoyée une seule fois, jamais journalisée.
     */
    public static String otpauthUri(String issuer, String login, byte[] secret) {
        String label = enc(issuer) + ":" + enc(login);
        return "otpauth://totp/" + label + "?secret=" + Base32.encode(secret) + "&issuer=" + enc(issuer)
                + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + STEP_SECONDS;
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
