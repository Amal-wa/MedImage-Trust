package tn.medimagetrust.common.token;

import jakarta.json.JsonObject;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Pied des jetons {@code v4.local} d'iam (code d'autorisation, jeton de rafraîchissement) : JSON compact
 * {@code {"kid":"k4.lid.…"}}, et rien d'autre. Même règle que {@link Footer} : lu <em>avant</em> l'authentification,
 * seulement pour choisir la clé dans un jeu fermé de clés connues ; il est petit, n'a qu'une clé {@code kid}, dont la
 * valeur doit avoir la forme exacte d'un identifiant PASERK {@code k4.lid} ; il est ensuite authentifié avec le jeton.
 */
public record LocalKeyFooter(String localKeyId) {

    /** {@code k4.lid.} suivi de 33 octets en base64url (44 caractères). */
    private static final Pattern LOCAL_KEY_ID = Pattern.compile("k4\\.lid\\.[A-Za-z0-9_-]{44}");

    public LocalKeyFooter {
        if (localKeyId == null || !LOCAL_KEY_ID.matcher(localKeyId).matches()) {
            throw new IllegalArgumentException("identifiant de clé PASERK invalide");
        }
    }

    /**
     * Lit un pied.
     *
     * @throws IllegalArgumentException pied vide, trop grand, pas du JSON, clé autre que {@code kid}, identifiant
     *                                  k4.lid mal formé
     */
    public static LocalKeyFooter parse(byte[] footer) {
        JsonObject o = StrictJson.object(footer, Footer.MAX_BYTES);
        if (o.size() != 1) {
            throw new IllegalArgumentException("Pied invalide");
        }
        return new LocalKeyFooter(StrictJson.string(o, "kid"));
    }

    /** Octets du JSON compact {@code {"kid":"…"}} (identifiant déjà validé, sans caractère à échapper). */
    public byte[] toBytes() {
        return ("{\"kid\":\"" + localKeyId + "\"}").getBytes(StandardCharsets.UTF_8);
    }
}
