package tn.medimagetrust.common.tenant;

import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Identifiants de tenant (un tenant = un établissement). Identifiant opaque : un UUID, écrit sous sa forme canonique
 * en minuscules ({@code 8-4-4-4-12}), la même que {@code uuid::text} de PostgreSQL.
 *
 * <p><b>D'où vient le tenant courant.</b> Côté api : uniquement du {@code tid} d'un jeton d'accès vérifié. Côté iam :
 * du tenant choisi à la connexion (paramètre {@code tenant} de {@code /oauth/authorize}), puis du {@code tid} du code,
 * du jeton de rafraîchissement ou du jeton d'accès, tous authentifiés. Jamais d'un en-tête, d'un paramètre ou d'un
 * chemin fourni par le client pour une ressource.</p>
 *
 * <p>{@link #PLATFORM} est réservé à ce qui précède l'identification d'un tenant ou ne lui appartient pas :
 * compteurs de ralentissement par adresse et par identifiant inconnu, événements d'audit de la plateforme (rotation
 * des clés, connexion vers un tenant inconnu). Aucun compte ne peut y être créé (contrainte SQL) et aucun jeton ne le
 * porte.</p>
 */
public final class TenantIds {

    /** Tenant de la plateforme (UUID nul), créé par la migration ; jamais celui d'un compte ni d'un jeton. */
    public static final UUID PLATFORM = new UUID(0L, 0L);

    /** Forme canonique (minuscules), seule acceptée à la lecture d'un jeton ou d'un paramètre. */
    public static final String REGEX = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    private static final Pattern CANONICAL = Pattern.compile(REGEX);

    private TenantIds() {
    }

    /**
     * Identifiant d'un tenant d'établissement lu dans un texte : forme canonique exacte, et jamais {@link #PLATFORM}.
     *
     * @return vide si le texte est absent, mal formé ou désigne la plateforme
     */
    public static Optional<UUID> parse(String text) {
        if (text == null || !CANONICAL.matcher(text).matches()) {
            return Optional.empty();
        }
        UUID id = UUID.fromString(text);
        return PLATFORM.equals(id) || !id.toString().equals(text) ? Optional.empty() : Optional.of(id);
    }

    /** Vrai si {@code text} est l'identifiant canonique d'un tenant d'établissement. */
    public static boolean isTenant(String text) {
        return parse(text).isPresent();
    }
}
