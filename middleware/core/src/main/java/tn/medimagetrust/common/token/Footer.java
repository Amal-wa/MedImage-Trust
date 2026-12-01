package tn.medimagetrust.common.token;

import jakarta.json.JsonObject;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Pied des jetons d'accès : JSON compact {@code {"kid":"k4.pid.…"}}, et rien d'autre. Le champ JSON s'appelle
 * {@code kid} (format PASETO inchangé) ; dans le code, sa valeur est un {@code paserkId}, identifiant de clé PASERK
 * {@code k4.pid}. À ne pas confondre avec le kid de 16 bits de crypto ({@code tn.medimagetrust.crypto.Kid}, charge W,
 * jeton S).
 *
 * <p>Le pied est lu <em>avant</em> la vérification de la signature, uniquement pour choisir la clé. Il n'est donc
 * pas encore authentifié : il est petit (512 octets au plus), ne contient qu'une clé {@code kid}, et cette valeur doit
 * avoir la forme exacte d'un identifiant PASERK {@code k4.pid}. Le choix de la clé se fait ensuite dans un jeu fermé
 * de clés connues (attaque {@code kid}) ; le pied est enfin couvert par la signature.</p>
 */
public record Footer(String paserkId) {

    /** Taille maximale d'un pied lu. */
    static final int MAX_BYTES = 512;

    /** {@code k4.pid.} suivi de 33 octets en base64url (44 caractères). */
    private static final Pattern PASERK_ID = Pattern.compile("k4\\.pid\\.[A-Za-z0-9_-]{44}");

    public Footer {
        if (paserkId == null || !PASERK_ID.matcher(paserkId).matches()) {
            throw new IllegalArgumentException("identifiant de clé PASERK invalide");
        }
    }

    /**
     * Lit un pied.
     *
     * @throws IllegalArgumentException pied vide, trop grand, pas du JSON, clé autre que {@code kid}, identifiant
     *                                  k4.pid mal formé
     */
    public static Footer parse(byte[] footer) {
        JsonObject o = StrictJson.object(footer, MAX_BYTES);
        if (o.size() != 1) {
            throw new IllegalArgumentException("Pied invalide");
        }
        return new Footer(StrictJson.string(o, "kid"));
    }

    /** Octets du JSON compact {@code {"kid":"…"}} (l'identifiant, déjà validé, ne contient aucun caractère à échapper). */
    public byte[] toBytes() {
        return ("{\"kid\":\"" + paserkId + "\"}").getBytes(StandardCharsets.UTF_8);
    }
}
