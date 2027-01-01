package tn.medimagetrust.common.security;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Contrôle ABAC des annotations {@link RequireAttribute}, après le contrôle des rôles
 * ({@code Priorities.AUTHORIZATION + 10}).
 *
 * <ul>
 *   <li>Requête sans principal : 401.</li>
 *   <li>{@code etab} : le tenant du jeton ({@code tid}, établissement) doit être égal au paramètre de chemin ; sinon
 *       <b>404</b> uniforme,
 *       identique à une ressource inexistante. Ces règles sont évaluées avant celles d'identité : un refus ne dit
 *       jamais qu'une ressource d'un autre établissement existe.</li>
 *   <li>{@code amr} : la méthode exigée (par exemple {@code otp}) doit figurer dans le jeton ; sinon <b>403</b>.</li>
 *   <li>Règle mal formée (normalement bloquée au démarrage) : 403, jamais d'accès.</li>
 * </ul>
 *
 * Chaque refus émet {@code ACCESS_DENIED} (sans la valeur reçue).
 */
@Provider
@ApplicationScoped
@Priority(Priorities.AUTHORIZATION + 10)
public class AttributeAuthorizationFilter implements ContainerRequestFilter {

    @Context
    ResourceInfo resourceInfo;

    @Inject
    Instance<AuditSink> auditSinks;

    private final Supplier<ResourceInfo> resource;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    /** Bean CDI. */
    public AttributeAuthorizationFilter() {
        this.resource = () -> resourceInfo;
        this.audit = Beans.single(() -> auditSinks);
        this.clock = Clock.systemUTC();
    }

    /** Dépendances explicites (tests sans serveur). */
    public AttributeAuthorizationFilter(ResourceInfo resourceInfo, Supplier<Optional<AuditSink>> audit, Clock clock) {
        Objects.requireNonNull(resourceInfo, "resourceInfo");
        this.resource = () -> resourceInfo;
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void filter(ContainerRequestContext request) {
        ResourceInfo info = resource.get();
        Class<?> type = info == null ? null : info.getResourceClass();
        Method method = info == null ? null : info.getResourceMethod();
        List<RequireAttribute> rules = SecurityAnnotations.attributes(type, method);
        if (rules.isEmpty()) {
            return;
        }
        MedImagePrincipal principal = Denials.principal(request);
        if (principal == null) {
            Denials.deny(request, audit.get(), AuditEventType.ACCESS_DENIED, null, "not_authenticated", clock,
                    Problems.unauthorized("Bearer"));
            return;
        }
        // Attributs de ressource d'abord : 404 uniforme.
        for (RequireAttribute rule : rules) {
            if (!SecurityAnnotations.isWellFormed(rule)) {
                Denials.deny(request, audit.get(), AuditEventType.ACCESS_DENIED, principal, "malformed_rule", clock,
                        Problems.response(403));
                return;
            }
            if (SecurityAnnotations.ETAB.equals(rule.name())) {
                // Établissement = tenant : le paramètre de chemin est comparé au tid du jeton vérifié (jamais l'inverse :
                // le chemin ne choisit pas le tenant, il désigne une ressource qui doit appartenir au tenant du jeton).
                String expected = request.getUriInfo().getPathParameters().getFirst(rule.param());
                if (!sameValue(principal.tid().toString(), expected)) {
                    Denials.deny(request, audit.get(), AuditEventType.ACCESS_DENIED, principal, "etab_mismatch",
                            clock, Problems.response(404));
                    return;
                }
            }
        }
        // Attributs d'identité : 403.
        for (RequireAttribute rule : rules) {
            if (SecurityAnnotations.AMR.equals(rule.name()) && !principal.amr().contains(rule.equals())) {
                Denials.deny(request, audit.get(), AuditEventType.ACCESS_DENIED, principal, "amr_missing", clock,
                        Problems.response(403));
                return;
            }
        }
    }

    /** Égalité en temps constant ; faux si l'une des valeurs manque. */
    private static boolean sameValue(String a, String b) {
        if (a == null || b == null || a.isEmpty()) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
