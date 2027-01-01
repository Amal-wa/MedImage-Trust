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
import tn.medimagetrust.common.token.AccessTokenVerifier;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Ré-authentification ({@link RequireRecentAuth}), après les contrôles de rôle et d'attribut
 * ({@code Priorities.AUTHORIZATION + 20}). Si {@code auth_time} est absent ou date de plus de {@code maxAgeSeconds} :
 * 401 avec {@code WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age=<n>} (RFC 9470) et
 * événement {@code REAUTH_REQUIRED}.
 */
@Provider
@ApplicationScoped
@Priority(Priorities.AUTHORIZATION + 20)
public class RecentAuthenticationFilter implements ContainerRequestFilter {

    @Context
    ResourceInfo resourceInfo;

    @Inject
    Instance<AuditSink> auditSinks;

    private final Supplier<ResourceInfo> resource;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    /** Bean CDI. */
    public RecentAuthenticationFilter() {
        this.resource = () -> resourceInfo;
        this.audit = Beans.single(() -> auditSinks);
        this.clock = Clock.systemUTC();
    }

    /** Dépendances explicites (tests sans serveur). */
    public RecentAuthenticationFilter(ResourceInfo resourceInfo, Supplier<Optional<AuditSink>> audit, Clock clock) {
        Objects.requireNonNull(resourceInfo, "resourceInfo");
        this.resource = () -> resourceInfo;
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** En-tête {@code WWW-Authenticate} d'un refus pour authentification trop ancienne. */
    public static String challenge(int maxAgeSeconds) {
        return "Bearer error=\"insufficient_user_authentication\", max_age=" + maxAgeSeconds;
    }

    @Override
    public void filter(ContainerRequestContext request) {
        ResourceInfo info = resource.get();
        Optional<RequireRecentAuth> rule = info == null ? Optional.empty()
                : SecurityAnnotations.recentAuthRule(info.getResourceClass(), info.getResourceMethod());
        if (rule.isEmpty()) {
            return;
        }
        MedImagePrincipal principal = Denials.principal(request);
        if (principal == null) {
            Denials.deny(request, audit.get(), AuditEventType.ACCESS_DENIED, null, "not_authenticated", clock,
                    Problems.unauthorized("Bearer"));
            return;
        }
        int maxAge = Math.max(1, rule.get().maxAgeSeconds());
        Instant authTime = principal.authTime();
        Instant now = clock.instant();
        // auth_time dans le futur au-delà de la tolérance d'horloge : incohérent, donc refusé aussi.
        if (authTime == null || Duration.between(authTime, now).compareTo(Duration.ofSeconds(maxAge)) > 0
                || authTime.isAfter(now.plus(AccessTokenVerifier.CLOCK_SKEW))) {
            Denials.deny(request, audit.get(), AuditEventType.REAUTH_REQUIRED, principal, "auth_time_too_old", clock,
                    Problems.unauthorized(challenge(maxAge), Problems.REAUTHENTICATION_REQUIRED));
        }
    }
}
