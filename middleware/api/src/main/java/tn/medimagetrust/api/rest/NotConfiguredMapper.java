package tn.medimagetrust.api.rest;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import jakarta.ws.rs.ext.ExceptionMapper;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.time.Clock;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Établissement sans clé utilisable → 503 « Service non configuré », événement d'audit et alerte (au lieu d'une 500
 * générique). Sans {@code Retry-After} : attendre ne sert à rien. La réponse ne dit pas ce qui manque ; le journal d'audit
 * et le journal du serveur le disent.
 */
@Provider
@ApplicationScoped
public class NotConfiguredMapper implements ExceptionMapper<ServiceNotConfiguredException> {

    @Context
    SecurityContext securityContext;

    @Inject
    Instance<AuditSink> auditSinks;

    private final Supplier<Optional<AuditSink>> given;

    /** Bean CDI. */
    public NotConfiguredMapper() {
        this.given = null;
    }

    /** Journal donné (tests). */
    NotConfiguredMapper(Supplier<Optional<AuditSink>> audit) {
        this.given = audit;
    }

    @Override
    public Response toResponse(ServiceNotConfiguredException exception) {
        String missing = exception.missing().code();
        SafeLog.error("Service non configuré pour un établissement ({0}) : requête refusée", missing);
        if (securityContext != null && securityContext.getUserPrincipal() instanceof MedImagePrincipal who) {
            // Journal indisponible : déjà signalé par Audit ; la requête est refusée de toute façon.
            Audit.record(sink(), AuditEvent.of(who.tid(), AuditEventType.SERVICE_NOT_CONFIGURED, who.sub(), null,
                    AuditOutcome.FAILURE, missing, Clock.systemUTC()));
        }
        return Problems.builder(503, Problems.SERVICE_NOT_CONFIGURED).build();
    }

    private Optional<AuditSink> sink() {
        if (given != null) {
            return given.get();
        }
        try {
            return auditSinks != null && auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
