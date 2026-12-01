package tn.medimagetrust.common.error;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.ext.Provider;

/**
 * Pose {@code Cache-Control: no-store} sur toute réponse d'erreur (statut ≥ 400), y compris celles qui ne passent par
 * aucun mapper de ce module : une erreur n'est jamais conservée par un cache.
 */
@Provider
public class ErrorNoStoreFilter implements ContainerResponseFilter {

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (response.getStatus() >= 400) {
            response.getHeaders().putSingle(HttpHeaders.CACHE_CONTROL, "no-store");
        }
    }
}
