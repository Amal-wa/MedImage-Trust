package tn.medimagetrust.iam.oauth;

/**
 * Erreurs OAuth (RFC 6749 §4.1.2.1 et §5.2) : un code par classe de refus, jamais de description qui distingue les
 * causes. Corps unique {@code {"error":"<code>"}}.
 */
public enum OAuthError {
    /** Paramètre absent, en double ou mal formé ; client ou {@code redirect_uri} non enregistrés ; Origin refusée. */
    INVALID_REQUEST(400, "invalid_request"),
    /** Client inconnu. */
    INVALID_CLIENT(401, "invalid_client"),
    /** Code, vérificateur PKCE ou jeton de rafraîchissement refusé (toutes causes confondues). */
    INVALID_GRANT(400, "invalid_grant"),
    /** {@code grant_type} non pris en charge (password, implicit, client_credentials…). */
    UNSUPPORTED_GRANT_TYPE(400, "unsupported_grant_type"),
    /** Identification refusée (compte inconnu, mot de passe faux, TOTP faux ou rejoué, compte en attente). */
    ACCESS_DENIED(400, "access_denied"),
    /** Origine absente ou étrangère sur un point d'accès qui lit un cookie (anti-CSRF). */
    FORBIDDEN_ORIGIN(403, "invalid_request"),
    /** Journal d'audit, base ou clés indisponibles : rien n'est accordé. */
    TEMPORARILY_UNAVAILABLE(503, "temporarily_unavailable");

    private final int status;
    private final String code;

    OAuthError(int status, String code) {
        this.status = status;
        this.code = code;
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }

    /** Corps JSON (sans caractère à échapper : codes fixes). */
    public String body() {
        return "{\"error\":\"" + code + "\"}";
    }
}
