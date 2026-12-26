package tn.medimagetrust.api.rest;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.common.limit.UsageGate;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Limite par compte et par famille d'opérations ({@link AccessMatrix.Rule#family()}), juste après {@link AccessMatrixFilter} :
 * un rôle interdit reçoit toujours son 404. Avant la ré-authentification : personne ne saisit son mot de passe pour rien. Avant
 * la lecture du corps : un envoi refusé n'est ni gardé en mémoire ni analysé, seulement reçu et jeté pour que la réponse arrive.
 *
 * <p>Émission clinique refusée : alerte dès la première fois ({@code EMISSION_LIMITED}). Une copie attendue n'est pas partie,
 * le responsable sécurité le sait, et la PWA le dit à la personne.</p>
 */
@Provider
@ApplicationScoped
@Priority(Priorities.AUTHORIZATION - 5)
public class UsageLimitFilter implements ContainerRequestFilter {

    /** Seule opération dont le refus prive un patient d'une copie. */
    private static final String CLINICAL_EMISSION = "emettreClinique";

    @Context
    ResourceInfo resourceInfo;

    @Inject
    ApiPersistence persistence;

    private final Supplier<UsageLimits> limits;
    private final Clock clock;

    /** Bean CDI. */
    public UsageLimitFilter() {
        this.clock = Clock.systemUTC();
        this.limits = () -> new UsageLimits(persistence.sessions(), clock);
    }

    /** Limites données (tests). */
    UsageLimitFilter(UsageLimits limits, Clock clock) {
        Objects.requireNonNull(limits, "limites");
        this.limits = () -> limits;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void filter(ContainerRequestContext request) {
        Optional<AccessMatrix.Rule> rule = AccessMatrix.find(resourceInfo.getResourceClass(), resourceInfo.getResourceMethod());
        // Opération publique, sans jeton ou absente de la matrice : décidée par le filtre précédent.
        if (rule.isEmpty() || rule.get().isPublic()
                || !(request.getSecurityContext().getUserPrincipal() instanceof MedImagePrincipal who)) {
            return;
        }
        if (!UsageGate.pass(request, who, limits.get(), rule.get().family(),
                CLINICAL_EMISSION.equals(rule.get().operation())) && request.hasEntity()) {
            Upload.discard(request.getEntityStream(), clock);
        }
    }
}
