package tn.medimagetrust.common.log;

import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Identifiant de corrélation de la requête en cours, porté par toutes les lignes de {@link SafeLog} et par tous les
 * événements d'audit. Posé par {@link CorrelationIdFilter} au début de la requête et retiré à la fin.
 */
public final class Correlation {

    /** En-tête HTTP lu et renvoyé. */
    public static final String HEADER = "X-Correlation-ID";

    /** Nom de la propriété de requête Jakarta REST qui porte l'identifiant. */
    public static final String PROPERTY = "tn.medimagetrust.correlationId";

    /** Valeur hors requête (démarrage, tâche de fond). */
    public static final String NONE = "none";

    private static final Pattern ACCEPTED = Pattern.compile("[A-Za-z0-9-]{8,64}");
    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();

    private Correlation() {
    }

    /** Vrai si la valeur reçue d'un client peut être reprise telle quelle : {@code ^[A-Za-z0-9-]{8,64}$}. */
    public static boolean isAcceptable(String value) {
        return value != null && ACCEPTED.matcher(value).matches();
    }

    /** Nouvel identifiant aléatoire (UUID de type 4, tiré par {@code SecureRandom}). */
    public static String newId() {
        return UUID.randomUUID().toString();
    }

    /** Identifiant de la requête en cours, ou {@link #NONE}. */
    public static String current() {
        String id = CURRENT.get();
        return id == null ? NONE : id;
    }

    /** Pose l'identifiant de la requête en cours (valeur déjà validée ou générée). */
    public static void set(String id) {
        if (!isAcceptable(id)) {
            throw new IllegalArgumentException("Identifiant de corrélation invalide");
        }
        CURRENT.set(id);
    }

    /** Retire l'identifiant à la fin de la requête. */
    public static void clear() {
        CURRENT.remove();
    }
}
