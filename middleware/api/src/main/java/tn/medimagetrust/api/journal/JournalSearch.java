package tn.medimagetrust.api.journal;

import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.EventType;

import java.time.Instant;

/**
 * Critères d'une page du journal, déjà analysés. {@code null} : pas de filtre.
 *
 * @param before      numéro exclu : la page ne contient que des entrées plus anciennes
 * @param correlation identifiant de corrélation exact
 */
public record JournalSearch(long before, int size, EventType type, AlertRule rule, String correlation, Instant from,
                            Instant to) {

    /** Avant la première page : aucune entrée n'a un numéro plus grand. */
    public static final long START = Long.MAX_VALUE;
}
