package tn.medimagetrust.common.watch;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.ext.Provider;

import java.util.Objects;

/** Donne le code de chaque réponse à {@link ServerErrors}, fourni par l'application (api ou iam). */
@Provider
@ApplicationScoped
public class ServerErrorFilter implements ContainerResponseFilter {

    @Inject
    ServerErrors errors;

    /** Bean CDI. */
    public ServerErrorFilter() {
    }

    /** Compteur donné (tests). */
    public ServerErrorFilter(ServerErrors errors) {
        this.errors = Objects.requireNonNull(errors, "erreurs");
    }

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        errors.count(response.getStatus());
    }
}
