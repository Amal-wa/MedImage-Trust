package tn.medimagetrust.api.rest;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Applique {@link AccessMatrix}, juste avant le filtre de rôles de RESTEasy ({@code Priorities.AUTHORIZATION - 10}).
 *
 * <ul>
 *   <li>Opération publique : passe.</li>
 *   <li>Aucun jeton : <b>401</b>, sans événement (un appel anonyme ne doit pas pouvoir remplir le journal).</li>
 *   <li>Rôle non admis, ou opération absente de la matrice : <b>404</b>, identique à celui d'une ressource
 *       inexistante, et événement {@code ACCESS_DENIED} dans la chaîne du tenant du jeton, avec le nom de
 *       l'opération.</li>
 * </ul>
 *
 * Le refus de rôle vient avant la ré-authentification : un 401 de ré-authentification ne révèle donc jamais une
 * opération à un rôle qui n'y a pas droit.
 */
@Provider
@ApplicationScoped
@Priority(Priorities.AUTHORIZATION - 10)
public class AccessMatrixFilter implements ContainerRequestFilter {

    @Context
    ResourceInfo resourceInfo;

    @Inject
    Instance<AuditSink> auditSinks;

    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    /** Bean CDI. */
    public AccessMatrixFilter() {
        this.audit = this::injectedSink;
        this.clock = Clock.systemUTC();
    }

    /** Destinataire d'audit explicite (tests sans serveur). */
    AccessMatrixFilter(Supplier<Optional<AuditSink>> audit, Clock clock) {
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void filter(ContainerRequestContext request) {
        Optional<AccessMatrix.Rule> rule = resourceInfo == null ? Optional.empty()
                : AccessMatrix.find(resourceInfo.getResourceClass(), resourceInfo.getResourceMethod());
        if (rule.isPresent() && rule.get().isPublic()) {
            return;
        }
        SecurityContext sc = request.getSecurityContext();
        if (sc == null || !(sc.getUserPrincipal() instanceof MedImagePrincipal principal)) {
            request.abortWith(Problems.unauthorized("Bearer"));
            return;
        }
        if (rule.isPresent() && rule.get().roles().stream().anyMatch(principal.roles()::contains)) {
            return;
        }
        Audit.record(audit.get(), AuditEvent.of(principal.tid(), AuditEventType.ACCESS_DENIED, principal.sub(),
                rule.map(AccessMatrix.Rule::operation).orElse(null), AuditOutcome.FAILURE,
                rule.isPresent() ? "role_denied" : "not_in_matrix", clock));
        request.abortWith(Problems.response(404));
    }

    private Optional<AuditSink> injectedSink() {
        try {
            return auditSinks != null && auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
