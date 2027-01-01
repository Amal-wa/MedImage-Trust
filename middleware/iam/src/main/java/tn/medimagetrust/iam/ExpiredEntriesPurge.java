package tn.medimagetrust.iam;

import jakarta.ejb.Schedule;
import jakarta.ejb.Singleton;
import jakarta.ejb.Startup;
import jakarta.inject.Inject;
import tn.medimagetrust.common.log.SafeLog;

/**
 * Purge automatique, toutes les 5 minutes, des entrées expirées de la liste partagée {@code revoked_token} (jetons
 * d'accès révoqués, codes et jetons de rafraîchissement consommés, familles révoquées) et des compteurs de
 * ralentissement inactifs ({@code login_throttle}), par la fonction {@code iam_purge_expired()} ; puis entretien des alertes sur
 * les connexions ({@code security_watch_sweep}) : refus non écrits résumés dans le journal, compteurs inactifs retirés.
 *
 * <p>Minuterie non persistante : chaque instance d'iam en exécute une, sans coordination. La purge est idempotente (un
 * {@code delete} des lignes expirées) : deux instances qui purgent en même temps suppriment chacune ce qui reste. Une
 * entrée expirée qui n'est pas encore purgée ne change rien : elle n'est plus consultée que pour un jeton déjà refusé
 * par sa propre expiration.</p>
 *
 * <p>Base injoignable : l'échec est journalisé, la minuterie continue ; aucune décision d'accès n'en dépend.</p>
 */
@Singleton
@Startup
public class ExpiredEntriesPurge {

    @Inject
    IamComponents components;

    /** Exécution périodique. */
    @Schedule(minute = "*/5", hour = "*", persistent = false)
    public void purge() {
        try {
            long removed = components.purgeExpired() + components.sweepWatch();
            if (removed > 0) {
                SafeLog.info("Purge d'iam : {0} entrée(s) expirée(s) supprimée(s)", removed);
            }
        } catch (RuntimeException e) {
            SafeLog.warn("Purge d'iam impossible ({0}) : nouvelle tentative au prochain passage",
                    e.getClass().getSimpleName());
        }
    }
}
