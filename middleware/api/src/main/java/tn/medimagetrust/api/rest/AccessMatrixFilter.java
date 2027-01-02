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
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.watch.SecurityAlerts;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BiConsumer;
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
 * <p>Un administrateur ne lit ni image, ni clé, ni journal : chacun de ses refus lève aussi l'alerte A5 pour le responsable
 * sécurité (SEC10), une par compte, par opération et par heure, avec son compteur. Alerte impossible à écrire : le refus reste un
 * 404 et le journal du serveur le dit.</p>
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

    @Inject
    Instance<ApiPersistence> persistence;

    private final Supplier<Optional<AuditSink>> audit;
    private final BiConsumer<MedImagePrincipal, String> attempts;
    private final Clock clock;

    /** Bean CDI. */
    public AccessMatrixFilter() {
        this.audit = this::injectedSink;
        this.attempts = (who, operation) -> attempt(persistence.get().sessions(), who, operation, Instant.now());
        this.clock = Clock.systemUTC();
    }

    /** Destinataire d'audit explicite (tests sans serveur). */
    AccessMatrixFilter(Supplier<Optional<AuditSink>> audit, Clock clock) {
        this(audit, (who, operation) -> { }, clock);
    }

    /** Même chose ; {@code attempts} reçoit chaque opération refusée à un administrateur. */
    AccessMatrixFilter(Supplier<Optional<AuditSink>> audit, BiConsumer<MedImagePrincipal, String> attempts, Clock clock) {
        this.attempts = Objects.requireNonNull(attempts, "attempts");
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
        if (rule.isPresent() && principal.roles().contains(Roles.ADMINISTRATEUR)) {
            try {
                attempts.accept(principal, rule.get().operation());
            } catch (RuntimeException e) {
                SafeLog.errorWithCause("Alerte sur une tentative d'administrateur non écrite", e);
            }
        }
        request.abortWith(Problems.response(404));
    }

    /** Alerte A5 dans la chaîne de l'établissement de ce compte : {@code A5:<compte>.<opération>}. */
    static void attempt(DataSessions sessions, MedImagePrincipal who, String operation, Instant now) {
        String subject = who.sub() + "." + operation;
        sessions.inTransaction(who.tid(), s -> {
            SecurityAlerts.raise(s, "A5", subject, subject, 1, now);
            return null;
        });
    }

    private Optional<AuditSink> injectedSink() {
        try {
            return auditSinks != null && auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
