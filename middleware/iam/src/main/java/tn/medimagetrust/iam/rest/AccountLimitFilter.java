package tn.medimagetrust.iam.rest;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.limit.RequestFamily;
import tn.medimagetrust.common.limit.UsageGate;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.iam.IamComponents;

import java.util.Objects;
import java.util.function.Supplier;

/**
 * Limite par compte des ressources {@link AdminOnly}, juste après le contrôle du rôle et avant la ré-authentification : même
 * compteur que l'administration servie par api. Limite atteinte : 429 avec {@code Retry-After}.
 */
@Provider
@AdminOnly
@ApplicationScoped
@Priority(Priorities.AUTHORIZATION - 5)
public class AccountLimitFilter implements ContainerRequestFilter {

    @Inject
    IamComponents components;

    private final Supplier<UsageLimits> limits;

    /** Bean CDI. */
    public AccountLimitFilter() {
        this.limits = () -> components.limits();
    }

    /** Limites données (tests). */
    AccountLimitFilter(UsageLimits limits) {
        Objects.requireNonNull(limits, "limites");
        this.limits = () -> limits;
    }

    @Override
    public void filter(ContainerRequestContext request) {
        // Sans principal, le filtre précédent a déjà répondu 401.
        if (request.getSecurityContext().getUserPrincipal() instanceof MedImagePrincipal who) {
            UsageGate.pass(request, who, limits.get(), RequestFamily.ADMINISTRATION, false);
        }
    }
}
