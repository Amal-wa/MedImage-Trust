package tn.medimagetrust.iam.throttle;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Ralentissement progressif des essais (dossier v2.6, SEC02) : <b>5 échecs en 5 min</b> imposent une attente de
 * <b>1 min</b>, doublée à chaque nouvelle série jusqu'à <b>15 min</b>, sans verrouillage définitif. Les compteurs sont
 * remis à zéro au succès. La même règle s'applique par compte, par adresse IP et par identifiant inconnu, toujours
 * avec des compteurs <b>en base</b> ({@link ThrottleStore}, colonnes du compte) : deux instances voient les mêmes.
 *
 * <p>Écart avec le prompt (3 échecs, délai doublé jusqu'à 30 s, verrouillage de 15 min après 10 échecs) : le dossier
 * fait foi. Pendant l'attente, tout essai est refusé avec la réponse générique, même avec le bon mot de passe.</p>
 */
public final class ThrottlePolicy {

    /** Échecs qui déclenchent une attente. */
    public static final int MAX_FAILURES = 5;
    /** Fenêtre de comptage des échecs. */
    public static final Duration WINDOW = Duration.ofMinutes(5);
    /** Première attente. */
    public static final Duration FIRST_WAIT = Duration.ofMinutes(1);
    /** Attente maximale. */
    public static final Duration MAX_WAIT = Duration.ofMinutes(15);
    /** Palier maximal : 1, 2, 4, 8 puis 15 min. */
    static final int MAX_LEVEL = 4;

    /**
     * État de ralentissement.
     *
     * @param failedCount  échecs dans la fenêtre en cours
     * @param windowStart  début de la fenêtre (null : aucune)
     * @param lockoutLevel palier atteint (0 : aucune attente encore imposée)
     * @param lockedUntil  fin de l'attente en cours (null : aucune)
     */
    public record State(int failedCount, Instant windowStart, int lockoutLevel, Instant lockedUntil) {
        /** État initial. */
        public static final State CLEAR = new State(0, null, 0, null);

        public State {
            if (failedCount < 0 || lockoutLevel < 0 || lockoutLevel > MAX_LEVEL + 1) {
                throw new IllegalArgumentException("État de ralentissement invalide");
            }
        }
    }

    private ThrottlePolicy() {
    }

    /** Attente restante, ou vide si un essai est permis maintenant. */
    public static Optional<Duration> waitRemaining(State s, Instant now) {
        if (s.lockedUntil() != null && now.isBefore(s.lockedUntil())) {
            return Optional.of(Duration.between(now, s.lockedUntil()));
        }
        return Optional.empty();
    }

    /** État après un échec. */
    public static State onFailure(State s, Instant now) {
        boolean newWindow = s.windowStart() == null || !now.isBefore(s.windowStart().plus(WINDOW));
        int count = newWindow ? 1 : s.failedCount() + 1;
        Instant start = newWindow ? now : s.windowStart();
        if (count >= MAX_FAILURES) {
            int level = Math.min(s.lockoutLevel(), MAX_LEVEL);
            Duration wait = FIRST_WAIT.multipliedBy(1L << level);
            if (wait.compareTo(MAX_WAIT) > 0) {
                wait = MAX_WAIT;
            }
            return new State(0, null, Math.min(level + 1, MAX_LEVEL + 1), now.plus(wait));
        }
        return new State(count, start, s.lockoutLevel(), s.lockedUntil());
    }

    /** État après un succès : tout est remis à zéro. */
    public static State onSuccess() {
        return State.CLEAR;
    }
}
