package tn.medimagetrust.iam.rest;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.IamComponents;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Refus des ressources {@link AdminOnly}, avant le filtre de rôles de RESTEasy et avant la ré-authentification, comme
 * {@code AccessMatrixFilter} d'api :
 * <ul>
 *   <li>aucun jeton : 401, sans événement (un appel anonyme ne doit pas pouvoir remplir le journal) ;</li>
 *   <li>autre rôle : <b>404</b>, identique à une ressource inexistante, et événement {@code ACCESS_DENIED}.</li>
 * </ul>
 */
@Provider
@AdminOnly
@ApplicationScoped
@Priority(Priorities.AUTHORIZATION - 10)
public class AdminOnlyFilter implements ContainerRequestFilter {

    @Inject
    IamComponents components;

    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    /** Bean CDI. */
    public AdminOnlyFilter() {
        this.audit = () -> Optional.ofNullable(components).map(IamComponents::auditSink);
        this.clock = Clock.systemUTC();
    }

    /** Destinataire d'audit explicite (tests sans serveur). */
    AdminOnlyFilter(Supplier<Optional<AuditSink>> audit, Clock clock) {
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void filter(ContainerRequestContext request) {
        SecurityContext sc = request.getSecurityContext();
        if (sc == null || !(sc.getUserPrincipal() instanceof MedImagePrincipal principal)) {
            request.abortWith(Problems.unauthorized("Bearer"));
            return;
        }
        if (principal.roles().contains(Roles.ADMINISTRATEUR)) {
            return;
        }
        Audit.record(audit.get(), AuditEvent.of(principal.tid(), AuditEventType.ACCESS_DENIED, principal.sub(),
                "comptes", AuditOutcome.FAILURE, "role_denied", clock));
        request.abortWith(Problems.response(404));
    }
}
