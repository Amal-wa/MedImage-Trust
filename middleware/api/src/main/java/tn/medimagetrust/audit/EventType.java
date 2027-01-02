package tn.medimagetrust.audit;

/**
 * Types d'événements journalisés (SEC07). Liste fermée : aucun type libre. C'est la seule liste des types de la chaîne :
 * le {@code CHECK} de {@code audit_log} (V1, remplacé par V9, V10, V14, V15, V16 et V20) la recopie ({@code AuditSchemaSyncTest}), et chaque type commun de
 * core ({@code AuditEventType}) y a une image fixée et testée ({@code AuditChainSink}, {@code AuditAdaptersTest}).
 */
public enum EventType {
    AUTH_SUCCESS,
    AUTH_FAILURE,
    /** Déconnexion volontaire : le jeton d'accès est révoqué (type commun TOKEN_REVOKED). */
    LOGOUT,
    ACCESS_DENIED,
    FILE_IMPORTED,
    /** Fichier rejeté par les contrôles d'entrée (SEC-D02) : compté par la règle A2. */
    FILE_REJECTED,
    ROI_VALIDATED,
    /** Refus de RONI par le clinicien : compté par la règle A4. */
    ROI_REFUSED,
    COPY_ISSUED,
    /** Émission dégradée d'une image non marquable : comptée par la règle A4. */
    COPY_ISSUED_DEGRADED,
    /** Téléchargement d'une copie déjà émise (type commun DOWNLOAD), distinct de son émission (COPY_ISSUED). */
    COPY_DOWNLOADED,
    /** Aperçu d'une copie reçue, demandé par son destinataire (CU15). */
    COPY_VIEWED,
    /** Copie non marquée refusée par la politique du destinataire ; écrit par la base dans les deux chaînes. */
    COPY_REFUSED,
    EXTRACTION_PERFORMED,
    /** Extraction du lien patient refusée : comptée par la règle A3. */
    EXTRACTION_DENIED,
    VERIFICATION_PERFORMED,
    COPY_ANALYZED,
    RESEARCH_EXPORT,
    RESEARCH_EXPORT_REFUSED,
    /** Changement de rôle ou de privilège : déclenche A5. */
    ROLE_CHANGE,
    /** Fermeture d'une relation d'échange ; écrit par la base chez les deux établissements. */
    EXCHANGE_CLOSED,
    /** Modification du registre de clés (SEC-K05). */
    KEY_REGISTRY_CHANGE,
    /** Rotation de la clé de signature des jetons d'accès d'iam (type commun KEY_ROTATION). */
    KEY_ROTATION,
    /** Écart de SHA-256 d'un original (SEC05) : déclenche A6. */
    ORIGINAL_HASH_MISMATCH,
    /** Tête de chaîne signée et écrite hors base : {@code anchor:<jour>.<numéro>}. */
    CHAIN_ANCHORED,
    /** Vérification de la chaîne et de ses ancrages : {@code chain:<entrées>.<anomalies>} ; échec : alerte A7. */
    CHAIN_VERIFIED,
    /** Contrôle quotidien des originaux : {@code originals:<contrôlés>.<altérés>}. */
    ORIGINALS_CHECKED,
    /** Fichier chiffré qu'aucune ligne ne désigne : son identifiant technique, écrit une seule fois. */
    ORPHAN_FILE,
    /** Contrôle quotidien des fichiers orphelins : {@code orphans:<contrôlés>.<orphelins>}. */
    ORPHANS_CHECKED,
    /** Établissement sans clé utilisable : opération refusée (503), déclenche une alerte du même nom. */
    SERVICE_NOT_CONFIGURED,
    /** Refus répétés non écrits un par un : {@code refusals:<nombre>} ; écrit par la base, une entrée pour tous. */
    REFUSALS_SUMMARY,
    /** Essai de restauration réussi, déclaré par l'outil d'administration dans la chaîne de la plateforme (SEC-R04). */
    RESTORE_TESTED,
    /** Alerte levée par le moteur de règles, inscrite dans la chaîne pour qu'on ne puisse pas la masquer (CA15). */
    ALERT_RAISED
}
