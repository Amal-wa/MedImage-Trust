package tn.medimagetrust.iam;

import jakarta.ejb.Schedule;
import jakarta.ejb.Singleton;
import jakarta.ejb.Startup;
import jakarta.inject.Inject;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.watch.ServerErrorRate;

/** Part des réponses 5xx d'iam, chaque minute (SEC-R04) ; même règle, même chaîne et même seuil qu'api. */
@Singleton
@Startup
public class ServerErrorWatch {

    @Inject
    IamComponents components;
    @Inject
    ServerErrorRate errors;

    /** Exécution périodique ; minuterie non persistante, une par instance. */
    @Schedule(minute = "*", hour = "*", persistent = false)
    public void watch() {
        try {
            components.watchErrors(errors);
        } catch (RuntimeException e) {
            SafeLog.error("Alerte sur les erreurs d'iam impossible à écrire ({0})", e.getClass().getSimpleName());
        }
    }
}
