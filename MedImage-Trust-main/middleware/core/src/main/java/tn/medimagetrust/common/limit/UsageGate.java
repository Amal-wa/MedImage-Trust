package tn.medimagetrust.common.limit;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;

/**
 * Limite d'un compte appliquée à une requête, avant la lecture de son corps : la même pour les filtres d'api et d'iam. Limite
 * atteinte : <b>429</b> avec {@code Retry-After}. Compteur illisible : <b>503</b> (échec fermé).
 */
public final class UsageGate {

    private UsageGate() {
    }

    /**
     * @param clinicalEmission émission clinique : son refus lève une alerte dès la première fois
     * @return vrai si la requête continue ; faux si elle est arrêtée ici
     */
    public static boolean pass(ContainerRequestContext request, MedImagePrincipal who, UsageLimits limits,
                               RequestFamily family, boolean clinicalEmission) {
        Optional<Duration> wait;
        try {
            wait = limits.take(who.tid(), UUID.fromString(who.sub()), family, clinicalEmission);
        } catch (RuntimeException e) {
            SafeLog.errorWithCause("Limite d'usage illisible : requête refusée", e);
            request.abortWith(Problems.response(503));
            return false;
        }
        if (wait.isEmpty()) {
            return true;
        }
        SafeLog.warn("Limite d''usage atteinte : famille {0}, attente {1} s", family.code(), wait.get().toSeconds());
        request.abortWith(tooMany(Problems.RATE_LIMITED, wait.get()));
        return false;
    }

    /** 429 du type donné, avec l'attente en secondes. */
    public static Response tooMany(String type, Duration wait) {
        return Problems.builder(429, type).header(HttpHeaders.RETRY_AFTER, wait.toSeconds()).build();
    }
}
