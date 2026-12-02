package tn.medimagetrust.common.audit;

/** Types d'événements d'audit communs à api et iam. Liste fermée. */
public enum AuditEventType {
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    MFA_FAILURE,
    PRIVILEGE_CHANGE,
    EMISSION,
    DOWNLOAD,
    VERIFICATION,
    /** Refus d'autorisation (rôle, attribut ABAC). */
    ACCESS_DENIED,
    /** Jeton d'accès refusé par le filtre d'authentification (le jeton n'est jamais journalisé). */
    AUTH_TOKEN_REJECTED,
    TOKEN_REVOKED,
    /** Ré-authentification exigée : {@code auth_time} trop ancien. */
    REAUTH_REQUIRED,
    /** Fichier suspect signalé par la lecture DICOM (jamais avec la valeur en cause). */
    SUSPICIOUS_FILE,
    /** Nouvelle clé de signature des jetons devenue active (iam). */
    KEY_ROTATION
}
