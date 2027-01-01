package tn.medimagetrust.common.limit;

import java.time.Duration;

/**
 * Toutes les limites d'usage, et elles seules (SEC08, SEC-A05). api et iam les lisent ici ; la base les reçoit en paramètres.
 * Mesures d'un usage normal et raisons : {@code middleware/api/docs/limites.md}.
 */
public final class UsagePolicy {

    /** Fenêtre des limites par famille : courte, pour qu'un refus ne bloque personne longtemps. */
    public static final Duration WINDOW = Duration.ofMinutes(1);

    /** Le suivi d'une émission interroge le serveur chaque seconde : 60 par minute et par onglet, plus la navigation. */
    static final int READS = 300;
    /** Une personne choisit chaque fichier à la main ; le dossier demande 20 opérations sensibles par minute. */
    static final int IMPORTS = 20;
    /** Même règle. Une émission avec ré-authentification compte pour deux : dix par minute restent possibles. */
    static final int EMISSIONS = 20;
    /** Même règle ; chaque contrôle relit un fichier entier. */
    static final int CHECKS = 20;
    /** Créer un compte prend deux à trois requêtes : vingt comptes par minute restent possibles. */
    static final int ADMINISTRATION = 60;

    /** Quotas quotidiens d'import par défaut. Par compte : valeurs du dossier (200 fichiers, 2 Gio). */
    static final int FILES_PER_ACCOUNT = 200;
    static final int MIB_PER_ACCOUNT = 2_048;
    /** Par établissement : dix comptes au quota le même jour. Au-delà, l'administrateur le décide. */
    static final int FILES_PER_TENANT = 2_000;
    static final int MIB_PER_TENANT = 20_480;
    /** Un quota ne descend pas sous la taille du plus gros fichier accepté : sinon, il interdirait tout import de cette taille. */
    static final int LARGEST_FILE_MIB = 80;

    /** Refus d'une même limite, par compte et par {@link #REFUSALS_WINDOW}, à partir desquels une alerte est levée. */
    public static final int REFUSALS_BEFORE_ALERT = 5;
    public static final Duration REFUSALS_WINDOW = Duration.ofHours(1);

    private UsagePolicy() {
    }
}
