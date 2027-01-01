package tn.medimagetrust.common.audit;

/** Types d'événements d'audit communs à api et iam. Liste fermée. */
public enum AuditEventType {
    LOGIN_SUCCESS,
    LOGIN_FAILURE,
    MFA_FAILURE,
    PRIVILEGE_CHANGE,
    EMISSION,
    /** Copie non marquée, émise en mode dégradé (comptée par l'alerte A4). Écrite par la base, avec le dépôt. */
    EMISSION_DEGRADED,
    DOWNLOAD,
    /** Aperçu d'une copie reçue, demandé par son destinataire. */
    COPY_PREVIEW,
    VERIFICATION,
    /** Extraction du lien patient ; un refus est compté par l'alerte A3. */
    EXTRACTION,
    /** Analyse d'une copie suspecte (CU08). */
    ANALYSIS,
    /** Export de recherche. Son succès est écrit par la base, avec le dépôt ; ici, les refus et les échecs. */
    RESEARCH_EXPORT,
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
    KEY_ROTATION,
    /** Import d'une image (ressource : son identifiant), ou fichier refusé à l'entrée (motif codé). */
    IMPORT,
    /** Masque RONI validé par une personne. */
    RONI_VALIDATED,
    /** Masque RONI refusé par une personne (compté par l'alerte A4). */
    RONI_REFUSED,
    /**
     * Refus de connexion d'iam ({@code /oauth/authorize}, {@code /reauth}) : la raison précise (code court) est le
     * motif de l'événement ; la réponse au client, elle, ne la révèle jamais.
     */
    LOGIN_REFUSED,
    /** Refus d'émission de jetons d'iam ({@code /oauth/token}) : raison précise en motif, jamais dans la réponse. */
    TOKEN_REFUSED,
    /** Administration d'un compte par les outils d'iam (désactivation, réactivation, nouveau second facteur). */
    ACCOUNT_ADMIN,
    /**
     * Alerte pour le responsable sécurité : compte activé depuis la même adresse ({@code <compte>.ip}) ou avec une session
     * ({@code <compte>.ses}) de l'administrateur qui a émis le code.
     */
    SAME_ORIGIN_ACTIVATION,
    /** Fichier gardé par la plateforme, illisible ou différent de son empreinte (alerte A6). */
    INTEGRITY_FAILURE,
    /** Établissement sans KEK ou sans clé de signature utilisable : service non configuré (alerte). */
    SERVICE_NOT_CONFIGURED
}
