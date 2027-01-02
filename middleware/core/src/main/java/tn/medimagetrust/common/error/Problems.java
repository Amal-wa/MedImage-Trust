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

    /** URN : établissement sans clé utilisable (503) ; attendre ne sert à rien, une personne doit agir. */
    public static final String SERVICE_NOT_CONFIGURED = "urn:medimage:problem:service-not-configured";
    /** URN : la RONI doit être validée par une autre personne que celle qui a importé l'image (409). */
    public static final String SECOND_PERSON_REQUIRED = "urn:medimage:problem:second-person-required";
    /** URN : mode dégradé interdit par la politique de l'établissement (409). */
    public static final String DEGRADED_MODE_FORBIDDEN = "urn:medimage:problem:degraded-mode-forbidden";
    /** URN : copie non marquée interdite pour cette cause, quel que soit le réglage (409). */
    public static final String UNMARKED_COPY_FORBIDDEN = "urn:medimage:problem:unmarked-copy-forbidden";
    /** URN : copie non marquée sans l'attestation « aucun texte visible » (409). */
    public static final String ATTESTATION_REQUIRED = "urn:medimage:problem:attestation-required";
    /** URN : copie non marquée soumise au réglage de l'établissement, qui l'interdit (409). */
    public static final String BURNED_IN_FORBIDDEN = "urn:medimage:problem:burned-in-forbidden";
    /** URN : copie non marquée permise par le réglage de l'établissement, mais sans motif de la liste (409). */
    public static final String UNMARKED_REASON_REQUIRED = "urn:medimage:problem:unmarked-reason-required";
    /** URN : nombre maximal de destinataires atteint pour cette image (409). */
    public static final String RECIPIENT_LIMIT = "urn:medimage:problem:recipient-limit";

    /** URN : trop de requêtes de ce compte pour cette famille d'opérations (429) ; {@code Retry-After} donne l'attente. */
    public static final String RATE_LIMITED = "urn:medimage:problem:rate-limited";
    /** URN : quota quotidien d'import atteint, pour le compte ou l'établissement (429) ; {@code Retry-After} : minuit UTC. */
    public static final String IMPORT_QUOTA_EXCEEDED = "urn:medimage:problem:import-quota-exceeded";

    /** URN : identifiant de connexion déjà pris dans l'établissement (409). */
    public static final String LOGIN_TAKEN = "urn:medimage:problem:login-taken";
    /** URN : cumul de rôles interdit ; un administrateur n'a aucun autre rôle (409). */
    public static final String ROLE_COMBINATION_FORBIDDEN = "urn:medimage:problem:role-combination-forbidden";
    /** URN : un administrateur ne modifie pas son propre compte (409). */
    public static final String OWN_ACCOUNT = "urn:medimage:problem:own-account";

    /** Titres propres à un type ; fixes, comme ceux des statuts. */
    private static final Map<String, String> TYPE_TITLES = Map.ofEntries(
            Map.entry(SERVICE_NOT_CONFIGURED, "Service non configuré"),
            Map.entry(SECOND_PERSON_REQUIRED, "Validation par une autre personne exigée"),
            Map.entry(DEGRADED_MODE_FORBIDDEN, "Mode dégradé interdit"),
            Map.entry(UNMARKED_COPY_FORBIDDEN, "Copie non marquée impossible pour cette image"),
            Map.entry(ATTESTATION_REQUIRED, "Attestation exigée pour une copie non marquée"),
            Map.entry(BURNED_IN_FORBIDDEN, "Copie non marquée interdite par l'établissement pour cette image"),
            Map.entry(UNMARKED_REASON_REQUIRED, "Motif exigé pour une copie non marquée"),
            Map.entry(RECIPIENT_LIMIT, "Nombre maximal de destinataires atteint"),
            Map.entry(RATE_LIMITED, "Trop de requêtes pour ce compte"),
            Map.entry(IMPORT_QUOTA_EXCEEDED, "Quota quotidien d'import atteint"),
            Map.entry(LOGIN_TAKEN, "Identifiant déjà pris"),
            Map.entry(ROLE_COMBINATION_FORBIDDEN, "Cumul de rôles interdit"),
            Map.entry(OWN_ACCOUNT, "Modification de son propre compte interdite"));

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
        return new Problem(type, TYPE_TITLES.getOrDefault(type, title(status)), status, null, Correlation.NONE.equals(corr) ? null : corr);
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
