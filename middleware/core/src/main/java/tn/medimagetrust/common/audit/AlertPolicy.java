package tn.medimagetrust.common.audit;

import java.time.Duration;

/**
 * Tous les seuils d'alerte, et eux seuls (SEC02, SEC07, SEC-R04). api et iam les lisent ici ; la base les reçoit en paramètres et n'en
 * définit aucun. Les limites d'usage ont leur propre liste : {@code common.limit.UsagePolicy}.
 *
 * <p>Principe : assez bas pour voir un essai lent ou réparti, assez haut pour qu'une faute de frappe n'alerte personne. Une
 * alerte qui se lève tous les jours n'est plus lue.</p>
 */
public final class AlertPolicy {

    // ------------------------------------------------------------------ connexions refusées

    /** A1 : refus sur un même compte. Même valeur que le ralentissement (SEC02) : un oubli ordinaire s'arrête avant. */
    public static final int ACCOUNT_FAILURES = 5;
    public static final Duration ACCOUNT_FAILURES_WINDOW = Duration.ofMinutes(5);

    /** A1B : essai lent, sous le seuil d'A1. */
    public static final int ACCOUNT_FAILURES_SLOW = 20;

    /**
     * ORIGIN_FAILURES : comptes différents refusés depuis une même origine, sans réussite depuis. Un compte qui finit par se
     * connecter n'est plus compté : les fautes de frappe d'un établissement qui sort par une seule adresse n'alertent pas.
     */
    public static final int ORIGIN_ACCOUNTS = 5;

    /**
     * SUCCESS_AFTER_FAILURES : refus qui rendent suspecte la connexion réussie qui les suit. Même nombre qu'A1, mais compté sur
     * {@link #WATCH_WINDOW} : c'est le cas le plus grave, un essai lent doit être vu aussi.
     */
    public static final int FAILURES_BEFORE_SUCCESS = 5;

    /** Fenêtre d'A1B, d'ORIGIN_FAILURES et de SUCCESS_AFTER_FAILURES. */
    public static final Duration WATCH_WINDOW = Duration.ofHours(1);

    // ------------------------------------------------------------------ une alerte par cas

    /** Un même cas ne lève qu'une alerte pendant cette durée ; ses répétitions font avancer son compteur. */
    public static final Duration ALERT_WINDOW = Duration.ofHours(1);

    /** Cas différents d'une même règle, par établissement et par fenêtre ; au-delà, une seule alerte « autres » les compte. */
    public static final int ALERTS_PER_RULE = 10;

    // ------------------------------------------------------------------ refus écrits un par un au journal

    /** Fenêtre des deux plafonds suivants. */
    public static final Duration REFUSALS_WINDOW = Duration.ofMinutes(15);
    /** Refus d'un même auteur (compte ou origine) : assez pour lire une série, trop peu pour remplir le journal. */
    public static final int REFUSALS_PER_AUTHOR = 30;
    /** Refus d'une chaîne, tous auteurs confondus : 29 000 entrées par jour au plus, quel que soit le nombre d'origines. */
    public static final int REFUSALS_PER_CHAIN = 300;

    // ------------------------------------------------------------------ règles d'api, comptées dans le journal

    /** A2 : fichiers refusés à l'entrée, par compte. */
    public static final int REJECTED_FILES = 3;
    public static final Duration REJECTED_FILES_WINDOW = Duration.ofHours(1);
    /** A3 : extractions du lien patient refusées, par compte. */
    public static final int REFUSED_EXTRACTIONS = 3;
    public static final Duration REFUSED_EXTRACTIONS_WINDOW = Duration.ofHours(1);
    /** A4 : émissions dégradées ou refus de RONI, par compte. */
    public static final int DEGRADED_EMISSIONS = 4;
    public static final Duration DEGRADED_EMISSIONS_WINDOW = Duration.ofHours(24);

    // ------------------------------------------------------------------ exploitation (SEC-R04), chaîne de la plateforme

    /**
     * SERVER_ERRORS : réponses 5xx d'une application en 5 minutes. Un nombre, pas les 2 % du dossier : une part obligerait à compter
     * chaque requête en base.
     */
    public static final int SERVER_ERRORS = 5;
    public static final Duration SERVER_ERRORS_WINDOW = Duration.ofMinutes(5);
    /** Minutes d'erreurs gardées en base. */
    public static final Duration SERVER_ERRORS_KEPT = Duration.ofHours(1);
    /** QUEUE_SATURATED : traitements en cours créés depuis plus longtemps. Autant que la file {@code medimage-imaging} de WildFly. */
    public static final int QUEUE_SATURATED_JOBS = 20;
    public static final Duration QUEUE_SATURATED_AFTER = Duration.ofMinutes(2);
    /**
     * REJECTIONS_SURGE : fichiers rejetés en 15 minutes, plus de 3 fois la médiane des quarts d'heure des 24 heures précédentes. À
     * partir de 10 : cette médiane est le plus souvent nulle, et A2 voit déjà 3 rejets d'un même compte.
     */
    public static final int REJECTIONS_FACTOR = 3;
    public static final Duration REJECTIONS_WINDOW = Duration.ofMinutes(15);
    public static final Duration REJECTIONS_REFERENCE = Duration.ofHours(24);
    public static final int REJECTIONS_FLOOR = 10;
    /** RESTORE_TEST_STALE : dernier essai de restauration plus ancien. */
    public static final Duration RESTORE_TEST_AGE = Duration.ofDays(30);

    private AlertPolicy() {
    }
}
