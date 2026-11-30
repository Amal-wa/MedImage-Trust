package tn.medimagetrust.common.token;

import jakarta.json.JsonObject;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * Pied des jetons d'accès : JSON compact {@code {"kid":"k4.pid.…"}}, et rien d'autre.
 *
 * <p>Le pied est lu <em>avant</em> la vérification de la signature, uniquement pour choisir la clé. Il n'est donc
 * pas encore authentifié : il est petit (512 octets au plus), ne contient qu'une clé {@code kid}, et cette valeur doit
 * avoir la forme exacte d'un identifiant PASERK {@code k4.pid}. Le choix de la clé se fait ensuite dans un jeu fermé
 * de clés connues (attaque {@code kid}) ; le pied est enfin couvert par la signature.</p>
 */
public record Footer(String kid) {

    /** Taille maximale d'un pied lu. */
    static final int MAX_BYTES = 512;

    /** {@code k4.pid.} suivi de 33 octets en base64url (44 caractères). */
    private static final Pattern KID = Pattern.compile("k4\\.pid\\.[A-Za-z0-9_-]{44}");

    public Footer {
        if (kid == null || !KID.matcher(kid).matches()) {
            throw new IllegalArgumentException("kid invalide");
        }
    }

    /**
     * Lit un pied.
     *
     * @throws IllegalArgumentException pied vide, trop grand, pas du JSON, clé autre que {@code kid}, kid mal formé
     */
    public static Footer parse(byte[] footer) {
        JsonObject o = StrictJson.object(footer, MAX_BYTES);
        if (o.size() != 1) {
            throw new IllegalArgumentException("Pied invalide");
        }
        return new Footer(StrictJson.string(o, "kid"));
    }

    /** Octets du JSON compact {@code {"kid":"…"}} (le kid, déjà validé, ne contient aucun caractère à échapper). */
    public byte[] toBytes() {
        return ("{\"kid\":\"" + kid + "\"}").getBytes(StandardCharsets.UTF_8);
    }
}
