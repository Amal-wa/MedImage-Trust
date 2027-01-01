package tn.medimagetrust.common.token;

import java.util.Base64;

/**
 * Base64url sans remplissage (RFC 4648 §5), en décodage strict : seuls {@code [A-Za-z0-9_-]} sont acceptés, sans
 * {@code =}, et la forme doit être canonique (bits de remplissage nuls). Une même suite d'octets n'a donc qu'un seul
 * encodage accepté : un jeton ne peut pas être modifié sans changer ses octets.
 */
public final class Base64Url {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private Base64Url() {
    }

    /** Encode sans remplissage. */
    public static String encode(byte[] bytes) {
        return ENCODER.encodeToString(bytes);
    }

    /**
     * Décode une chaîne base64url canonique sans remplissage.
     *
     * @throws IllegalArgumentException chaîne absente, caractère interdit, longueur impossible ou forme non canonique
     */
    public static byte[] decode(String text) {
        if (text == null) {
            throw new IllegalArgumentException("Encodage base64url invalide");
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
                    || c == '_';
            if (!ok) {
                throw new IllegalArgumentException("Encodage base64url invalide");
            }
        }
        if (text.length() % 4 == 1) {
            throw new IllegalArgumentException("Encodage base64url invalide");
        }
        byte[] bytes = DECODER.decode(text);
        if (!ENCODER.encodeToString(bytes).equals(text)) {
            throw new IllegalArgumentException("Encodage base64url invalide");
        }
        return bytes;
    }
}
