package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.token.Base64Url;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.regex.Pattern;

/**
 * PKCE (RFC 7636), méthode {@code S256} seule : {@code code_challenge = BASE64URL(SHA-256(ASCII(code_verifier)))}.
 * La méthode {@code plain} est refusée (OAuth 2.1 §4.1.1, RFC 9700 §2.1.1).
 */
public final class Pkce {

    /** Seule méthode acceptée. */
    public static final String S256 = "S256";

    /** RFC 7636 §4.1 : 43 à 128 caractères non réservés. */
    private static final Pattern VERIFIER = Pattern.compile("[A-Za-z0-9._~-]{43,128}");
    /** SHA-256 en base64url sans remplissage : 43 caractères. */
    private static final Pattern CHALLENGE = Pattern.compile("[A-Za-z0-9_-]{43}");

    private Pkce() {
    }

    public static boolean isChallenge(String challenge) {
        return challenge != null && CHALLENGE.matcher(challenge).matches();
    }

    public static boolean isVerifier(String verifier) {
        return verifier != null && VERIFIER.matcher(verifier).matches();
    }

    /** {@code BASE64URL(SHA-256(ASCII(verifier)))}. */
    public static String challengeOf(String verifier) {
        try {
            return Base64Url.encode(MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible");
        }
    }

    /** Vrai si le vérificateur correspond au challenge ; comparaison en temps constant. */
    public static boolean matches(String verifier, String challenge) {
        if (!isVerifier(verifier) || !isChallenge(challenge)) {
            return false;
        }
        return MessageDigest.isEqual(challengeOf(verifier).getBytes(StandardCharsets.US_ASCII),
                challenge.getBytes(StandardCharsets.US_ASCII));
    }
}
