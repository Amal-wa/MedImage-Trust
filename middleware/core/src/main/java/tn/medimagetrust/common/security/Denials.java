package tn.medimagetrust.common.security;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.tenant.TenantIds;

import java.time.Clock;
import java.util.Optional;

/** Refus d'autorisation : événement d'audit puis réponse générique. */
final class Denials {

    private Denials() {
    }

    /** Principal du jeton, ou null si la requête n'est pas authentifiée par {@link AuthenticationFilter}. */
    static MedImagePrincipal principal(ContainerRequestContext request) {
        SecurityContext sc = request.getSecurityContext();
        return sc != null && sc.getUserPrincipal() instanceof MedImagePrincipal p ? p : null;
    }

    /**
     * Audite le refus (l'échec d'écriture est journalisé : la requête est refusée de toute façon) et l'interrompt.
     * Chaîne du tenant du jeton vérifié ; sans principal, chaîne de la plateforme.
     */
    static void deny(ContainerRequestContext request, Optional<AuditSink> sink, AuditEventType type,
                     MedImagePrincipal principal, String reason, Clock clock, Response response) {
        Audit.record(sink, AuditEvent.of(principal == null ? TenantIds.PLATFORM : principal.tid(), type,
                principal == null ? null : principal.sub(), null, AuditOutcome.FAILURE, reason, clock));
        request.abortWith(response);
    }
}
