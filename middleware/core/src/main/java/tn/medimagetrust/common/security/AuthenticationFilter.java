package tn.medimagetrust.common.security;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.InvalidTokenException;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Authentification par jeton d'accès PASETO {@code v4.public} : {@code Authorization: Bearer v4.public.…}.
 *
 * <ul>
 *   <li>Sans en-tête {@code Authorization} : la requête passe <b>sans principal</b>. Un point d'accès
 *       {@code @PermitAll} reste accessible ; {@code @RolesAllowed} la refuse en 401.</li>
 *   <li>En-tête présent : refus si plusieurs en-têtes ou plusieurs jetons, schéma autre que {@code Bearer}, jeton de
 *       plus de 4 Kio ; refus si la configuration est incomplète, si aucune liste de révocation ou aucun journal
 *       d'audit n'est disponible (échec fermé) ; puis vérification complète du jeton
 *       ({@link AccessTokenVerifier}) et de l'empreinte anti-vol (cookie {@value FingerprintCookie#NAME} comparé à
 *       {@code fph} en temps constant).</li>
 *   <li>Succès : un {@link TokenSecurityContext} portant un {@link MedImagePrincipal} est installé.</li>
 *   <li>Échec : 401 avec {@code WWW-Authenticate: Bearer error="invalid_token"} et un corps RFC 9457 générique ;
 *       événement d'audit {@code AUTH_TOKEN_REJECTED} avec un code de motif, jamais le jeton.</li>
 * </ul>
 */
@Provider
@ApplicationScoped
@Priority(Priorities.AUTHENTICATION)
public class AuthenticationFilter implements ContainerRequestFilter {

    /** En-tête {@code WWW-Authenticate} d'un refus de jeton (RFC 6750 §3.1). */
    public static final String INVALID_TOKEN = "Bearer error=\"invalid_token\"";

    /** Taille maximale d'un jeton : 4 Kio. */
    static final int MAX_TOKEN_LENGTH = 4096;

    /** Schéma insensible à la casse (RFC 9110 §11.1), un seul espace, un seul jeton sans virgule ni espace. */
    private static final Pattern BEARER = Pattern.compile("(?i:bearer) ([A-Za-z0-9._-]+)");

    @Inject
    SecurityConfiguration configuration;

    @Inject
    Instance<TokenRevocationList> revocationLists;

    @Inject
    Instance<AuditSink> auditSinks;

    private final Supplier<SecurityConfiguration> config;
    private final Supplier<Optional<TokenRevocationList>> revocations;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    /** Bean CDI : dépendances injectées. */
    public AuthenticationFilter() {
        this.config = () -> configuration;
        this.revocations = Beans.single(() -> revocationLists);
        this.audit = Beans.single(() -> auditSinks);
        this.clock = Clock.systemUTC();
    }

    /** Dépendances explicites (tests sans serveur). */
    public AuthenticationFilter(SecurityConfiguration configuration,
                                Supplier<Optional<TokenRevocationList>> revocations,
                                Supplier<Optional<AuditSink>> audit, Clock clock) {
        Objects.requireNonNull(configuration, "configuration");
        this.config = () -> configuration;
        this.revocations = Objects.requireNonNull(revocations, "revocations");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public void filter(ContainerRequestContext request) {
        List<String> headers = request.getHeaders().get(HttpHeaders.AUTHORIZATION);
        if (headers == null || headers.isEmpty()) {
            return; // anonyme : @PermitAll accessible, @RolesAllowed refusé en 401
        }
        try {
            authenticate(request, headers);
        } catch (RuntimeException e) {
            // Erreur interne inattendue : refus, jamais d'accès.
            reject(request, "internal_error");
        }
    }

    private void authenticate(ContainerRequestContext request, List<String> headers) {
        if (headers.size() != 1) {
            reject(request, "malformed_header");
            return;
        }
        String header = headers.get(0);
        if (header == null || header.length() > MAX_TOKEN_LENGTH + 7) {
            reject(request, "malformed_header");
            return;
        }
        Matcher m = BEARER.matcher(header);
        if (!m.matches() || m.group(1).length() > MAX_TOKEN_LENGTH) {
            reject(request, "malformed_header");
            return;
        }
        Optional<SecurityConfiguration.Settings> settings = Optional.ofNullable(config.get())
                .flatMap(SecurityConfiguration::settings);
        if (settings.isEmpty()) {
            reject(request, "configuration_missing");
            return;
        }
        Optional<TokenRevocationList> revocationList = revocations.get();
        if (revocationList.isEmpty()) {
            reject(request, "revocation_unavailable");
            return;
        }
        if (audit.get().isEmpty()) {
            reject(request, "audit_unavailable");
            return;
        }
        AccessTokenVerifier verifier = new AccessTokenVerifier(settings.get().issuer(), settings.get().audience(),
                settings.get().keys()::resolve, revocationList.get()::isRevoked, clock);
        AccessTokenClaims claims;
        try {
            claims = verifier.verify(m.group(1));
        } catch (InvalidTokenException e) {
            reject(request, "invalid_token");
            return;
        }
        Cookie cookie = request.getCookies() == null ? null : request.getCookies().get(FingerprintCookie.NAME);
        if (cookie == null || !FingerprintCookie.matches(cookie.getValue(), claims.fph())) {
            reject(request, "fingerprint_mismatch");
            return;
        }
        boolean secure = request.getSecurityContext() != null && request.getSecurityContext().isSecure();
        request.setSecurityContext(new TokenSecurityContext(MedImagePrincipal.of(claims), secure));
    }

    private void reject(ContainerRequestContext request, String reason) {
        Audit.record(audit.get(), AuditEvent.of(AuditEventType.AUTH_TOKEN_REJECTED, null, null,
                AuditOutcome.FAILURE, reason, clock));
        request.abortWith(Problems.unauthorized(INVALID_TOKEN));
    }
}
