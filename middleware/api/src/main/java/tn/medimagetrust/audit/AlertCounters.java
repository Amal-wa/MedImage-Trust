package tn.medimagetrust.audit;

import java.time.Duration;
import java.util.OptionalInt;
import java.util.Set;

/**
 * Décompte des règles à seuil (A1, A1B, A2, A3, A4), hors de l'application : aucun compteur n'y est gardé, donc un redémarrage ou
 * une seconde instance ne change rien. En production, {@code api.data.PostgresAlertCounters}.
 */
public interface AlertCounters {

    /**
     * Compte les événements de ces types écrits par l'acteur de {@code event} pendant {@code window}, {@code event} compris (il
     * est déjà dans la chaîne). Seuil atteint : l'alerte est inscrite dans la chaîne, une fois par acteur et par fenêtre ; les
     * répétitions font avancer son compteur.
     *
     * @return nombre d'événements si une alerte vient d'être inscrite, vide sinon
     * @throws AuditException décompte impossible : l'appelant refuse l'opération
     */
    OptionalInt count(AlertRule rule, Set<EventType> types, int threshold, Duration window, AuditEvent event);
}
