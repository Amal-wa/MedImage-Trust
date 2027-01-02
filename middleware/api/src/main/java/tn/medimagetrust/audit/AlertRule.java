package tn.medimagetrust.audit;

/** Règles d'alerte (SEC07 A1–A7, SEC02, SEC-R04, MT28). */
public enum AlertRule {
    /** >= 5 échecs de connexion en 5 min sur un compte. */
    A1,
    /** >= 20 échecs de connexion en 1 h sur un compte (SEC02). */
    A1B,
    /** >= 3 rejets de fichiers suspects par un utilisateur en 1 h. */
    A2,
    /** >= 3 extractions refusées en 1 h. */
    A3,
    /** 4e émission dégradée ou refus de RONI en 24 h. */
    A4,
    /**
     * Tout changement de privilège ou du registre des clés ({@code A5:kek_active.<kid>}, {@code A5:key_revoked.<kid>}, SEC-K05), et
     * toute opération refusée à un administrateur : images, clés, journal ({@code A5:<compte>.<opération>}, SEC10).
     */
    A5,
    /** Écart de SHA-256 d'un original. */
    A6,
    /** Rupture de la chaîne du journal ou de ses ancrages. */
    A7,
    /** Ancrage impossible (MT28). */
    ANCHOR_FAILURE,
    /** Dernière vérification de chaîne vieille de plus de 26 h (SEC-R04, MT28). */
    VERIFICATION_STALE,
    /** Toute émission d'une copie non marquée (SEC-D08) ; inscrite par la base, dans la transaction du dépôt. */
    DEGRADED_EMISSION,
    /**
     * Compte activé depuis l'adresse ou la session de l'administrateur qui a émis son code (SEC10) ; inscrite par iam, avec le
     * compte et la cause : {@code SAME_ORIGIN_ACTIVATION:<compte>.ip} ou {@code .ses}.
     */
    SAME_ORIGIN_ACTIVATION,
    /** Établissement sans clé utilisable : import ou émission refusé. */
    SERVICE_NOT_CONFIGURED,
    /** Fichiers chiffrés qu'aucune ligne ne désigne ; inscrite dans la chaîne de la plateforme. */
    ORPHAN_FILES,
    /** Clé active sans export hors ligne : la perte du serveur rendrait ses fichiers illisibles. */
    KEY_NOT_EXPORTED,
    /** Connexions refusées sur plusieurs comptes depuis une même origine ; précision : pseudonyme de l'origine. */
    ORIGIN_FAILURES,
    /**
     * Connexion réussie juste après une série de refus : le cas le plus grave, un accès a peut-être été obtenu. Précision :
     * {@code <compte>.cpt} (refus sur ce compte) ou {@code <compte>.ori} (refus sur d'autres comptes, même origine).
     */
    SUCCESS_AFTER_FAILURES,
    /** Limite d'usage dépassée plusieurs fois ; précision : {@code <compte>.<famille>}, ou le quota d'import atteint. */
    LIMIT_EXCEEDED,
    /** Émission clinique refusée par la limite d'usage, dès la première fois : une copie attendue n'est pas partie. */
    EMISSION_LIMITED,
    /** Hausse des fichiers rejetés, tous établissements confondus (SEC-R04) ; chaîne de la plateforme, comme les trois suivantes. */
    REJECTIONS_SURGE,
    /** Trop de réponses 5xx (SEC-R04) ; précision : {@code <application>.<erreurs>}. */
    SERVER_ERRORS,
    /** Trop de traitements en cours depuis trop longtemps (SEC-R04) ; précision : {@code imagerie.<traitements>}. */
    QUEUE_SATURATED,
    /** Aucun essai de restauration depuis plus de 30 jours (SEC-R04). */
    RESTORE_TEST_STALE
}
