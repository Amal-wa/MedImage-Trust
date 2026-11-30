package tn.medimagetrust.common.error;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.common.log.Correlation;

import java.util.Map;

/**
 * Réponses d'erreur RFC 9457 : titre générique par statut, {@code Cache-Control: no-store}, identifiant de
 * corrélation. Utilisé par les ExceptionMappers et par les filtres de sécurité.
 */
public final class Problems {

    /** URN du refus pour authentification trop ancienne (RFC 9470). */
    public static final String REAUTHENTICATION_REQUIRED = "urn:medimage:problem:reauthentication-required";

    private static final Map<Integer, String> TITLES = Map.ofEntries(
            Map.entry(400, "Requête invalide"),
            Map.entry(401, "Authentification requise"),
            Map.entry(403, "Accès refusé"),
            Map.entry(404, "Ressource introuvable"),
            Map.entry(405, "Méthode non autorisée"),
            Map.entry(406, "Format de réponse non disponible"),
            Map.entry(409, "Conflit"),
            Map.entry(413, "Fichier trop volumineux"),
            Map.entry(415, "Type de contenu non pris en charge"),
            Map.entry(422, "Requête non traitable"),
            Map.entry(429, "Trop de requêtes"),
            Map.entry(500, "Erreur interne"),
            Map.entry(503, "Service indisponible"));

    private Problems() {
    }

    /** Titre générique d'un statut ; un statut sans titre propre reçoit celui de sa classe (4xx ou 5xx). */
    public static String title(int status) {
        String title = TITLES.get(status);
        if (title != null) {
            return title;
        }
        return status >= 500 ? TITLES.get(500) : TITLES.get(400);
    }

    /** Statut ramené à une erreur : tout statut hors 4xx/5xx devient 500. */
    static int errorStatus(int status) {
        return status >= 400 && status <= 599 ? status : 500;
    }

    /** Corps d'erreur du statut, avec l'identifiant de corrélation courant. */
    public static Problem problem(int status, String type) {
        String corr = Correlation.current();
        return new Problem(type, title(status), status, null, Correlation.NONE.equals(corr) ? null : corr);
    }

    /** Réponse d'erreur générique. */
    public static Response response(int status) {
        return builder(status, Problem.ABOUT_BLANK).build();
    }

    /** Réponse 401 avec l'en-tête {@code WWW-Authenticate} donné. */
    public static Response unauthorized(String wwwAuthenticate) {
        return unauthorized(wwwAuthenticate, Problem.ABOUT_BLANK);
    }

    /** Réponse 401 avec l'en-tête {@code WWW-Authenticate} et le type donnés. */
    public static Response unauthorized(String wwwAuthenticate, String type) {
        return builder(401, type).header(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticate).build();
    }

    /** Constructeur de réponse d'erreur (pour ajouter des en-têtes sûrs). */
    public static Response.ResponseBuilder builder(int status, String type) {
        int s = errorStatus(status);
        return Response.status(s)
                .type(Problem.MEDIA_TYPE)
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .entity(problem(s, type).toJson());
    }
}
