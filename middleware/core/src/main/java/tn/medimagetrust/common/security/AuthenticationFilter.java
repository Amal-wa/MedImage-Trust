package tn.medimagetrust.common.security;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.InvalidTokenException;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Authentification par jeton d'accès PASETO {@code v4.public} : {@code Authorization: Bearer v4.public.…}.
 *
 * <ul>
 *   <li>Sans en-tête {@code Authorization} : la requête passe <b>sans principal</b>. Le filtre installe un contexte
 *       anonyme ({@link TokenSecurityContext#anonymous}) à la place de celui du conteneur : aucun principal ni rôle ne
 *       vient d'ailleurs que du jeton. Un point d'accès {@code @PermitAll} reste accessible ; {@code @RolesAllowed} la
 *       refuse en 401.</li>
 *   <li>En-tête présent : refus si plusieurs en-têtes ou plusieurs jetons, schéma autre que {@code Bearer}, jeton de
 *       plus de 4 Kio ; refus si la configuration est incomplète, si aucune liste de révocation ou aucun journal
 *       d'audit n'est disponible (échec fermé) ; puis vérification complète du jeton
 *       ({@link AccessTokenVerifier}) et de l'empreinte anti-vol (cookie {@value FingerprintCookie#NAME} présent une
 *       seule fois dans les en-têtes {@code Cookie}, comparé à {@code fph} en temps constant).</li>
 *   <li>Succès : un {@link TokenSecurityContext} portant un {@link MedImagePrincipal} est installé.</li>
 *   <li>Échec : 401 avec {@code WWW-Authenticate: Bearer error="invalid_token"} et un corps RFC 9457 générique ;
 *       événement d'audit {@code AUTH_TOKEN_REJECTED} avec un code de motif, jamais le jeton.</li>
 * </ul>
 *
 * <p><b>Échec fermé.</b> {@link #decide} rend une décision explicite. La décision par défaut est le refus, et seule une
 * {@link Decision.Authenticated}, produite après tous les contrôles, installe un principal. Aucune décision ne dépend
 * du chemin, de l'URI ni d'un autre en-tête que {@code Authorization} et {@code Cookie} : ce filtre n'a pas de chemin
 * public (les points d'accès publics sont décidés par {@code @PermitAll}, sur la méthode résolue par Jakarta REST).</p>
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

    /** Décision du filtre : seule {@link Authenticated} installe un principal. */
    sealed interface Decision {
        /** Aucun en-tête {@code Authorization} : contexte anonyme, sans principal ni rôle. */
        record Anonymous() implements Decision {
        }

        /** Tous les contrôles sont passés. */
        record Authenticated(MedImagePrincipal principal) implements Decision {
        }

        /** Refus (401), avec un code de motif fixé par le code. */
        record Rejected(String reason) implements Decision {
        }
    }

    private static final Decision INTERNAL_ERROR = new Decision.Rejected("internal_error");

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
        Decision decision = INTERNAL_ERROR; // par défaut : refus
        try {
            decision = decide(request);
        } catch (RuntimeException e) {
            decision = INTERNAL_ERROR; // erreur interne inattendue : refus, jamais d'accès
        }
        switch (decision) {
            case Decision.Authenticated a ->
                    request.setSecurityContext(new TokenSecurityContext(a.principal(), secure(request)));
            case Decision.Anonymous a -> request.setSecurityContext(TokenSecurityContext.anonymous(secure(request)));
            case Decision.Rejected r -> reject(request, r.reason());
        }
    }

    /** Décision sur les seuls en-têtes {@code Authorization} et {@code Cookie} ; jamais sur le chemin. */
    Decision decide(ContainerRequestContext request) {
        List<String> headers = request.getHeaders().get(HttpHeaders.AUTHORIZATION);
        if (headers == null || headers.isEmpty()) {
            return new Decision.Anonymous(); // @PermitAll accessible, @RolesAllowed refusé en 401
        }
        if (headers.size() != 1) {
            return new Decision.Rejected("malformed_header");
        }
        String header = headers.get(0);
        if (header == null || header.length() > MAX_TOKEN_LENGTH + 7) {
            return new Decision.Rejected("malformed_header");
        }
        Matcher m = BEARER.matcher(header);
        if (!m.matches() || m.group(1).length() > MAX_TOKEN_LENGTH) {
            return new Decision.Rejected("malformed_header");
        }
        Optional<SecurityConfiguration.Settings> settings = Optional.ofNullable(config.get())
                .flatMap(SecurityConfiguration::settings);
        if (settings.isEmpty()) {
            return new Decision.Rejected("configuration_missing");
        }
        Optional<TokenRevocationList> revocationList = revocations.get();
        if (revocationList.isEmpty()) {
            return new Decision.Rejected("revocation_unavailable");
        }
        if (audit.get().isEmpty()) {
            return new Decision.Rejected("audit_unavailable");
        }
        TokenRevocationList list = revocationList.get();
        // Liste lue dans le tenant du jeton (tid vérifié) : rien d'autre que le jeton ne choisit le tenant.
        AccessTokenVerifier verifier = AccessTokenVerifier.ofTenants(settings.get().issuer(),
                settings.get().audience(), settings.get().keys()::resolve,
                (tid, id) -> list.isRevoked(UUID.fromString(tid), id), clock);
        AccessTokenClaims claims;
        try {
            claims = verifier.verify(m.group(1));
        } catch (InvalidTokenException e) {
            return new Decision.Rejected("invalid_token");
        }
        Optional<String> fingerprint = singleFingerprintCookie(request);
        if (fingerprint.isEmpty() || !FingerprintCookie.matches(fingerprint.get(), claims.fph())) {
            return new Decision.Rejected("fingerprint_mismatch");
        }
        return new Decision.Authenticated(MedImagePrincipal.of(claims));
    }

    /**
     * Valeur du cookie d'empreinte, lue dans les en-têtes {@code Cookie} bruts : vide s'il est absent ou présent plus
     * d'une fois (un client qui envoie deux valeurs ne choisit pas celle que le serveur compare). Les séparateurs
     * {@code ;} (RFC 6265) et {@code ,} (RFC 2109) sont comptés tous les deux.
     */
    static Optional<String> singleFingerprintCookie(ContainerRequestContext request) {
        List<String> cookieHeaders = request.getHeaders().get(HttpHeaders.COOKIE);
        if (cookieHeaders == null) {
            return Optional.empty();
        }
        String value = null;
        int count = 0;
        for (String header : cookieHeaders) {
            if (header == null) {
                continue;
            }
            for (String pair : header.split("[;,]")) {
                int eq = pair.indexOf('=');
                if (eq > 0 && pair.substring(0, eq).trim().equals(FingerprintCookie.NAME)) {
                    count++;
                    value = pair.substring(eq + 1).trim();
                }
            }
        }
        return count == 1 ? Optional.of(value) : Optional.empty();
    }

    private static boolean secure(ContainerRequestContext request) {
        try {
            return request.getSecurityContext() != null && request.getSecurityContext().isSecure();
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Refus d'abord (la requête est arrêtée quoi qu'il arrive ensuite), puis événement d'audit. */
    private void reject(ContainerRequestContext request, String reason) {
        request.abortWith(Problems.unauthorized(INVALID_TOKEN));
        try {
            // Jeton refusé : aucun tenant authentifié, chaîne de la plateforme.
            Audit.record(audit.get(), AuditEvent.of(TenantIds.PLATFORM, AuditEventType.AUTH_TOKEN_REJECTED, null,
                    null, AuditOutcome.FAILURE, reason, clock));
        } catch (RuntimeException e) {
            SafeLog.error("Audit du refus d'authentification impossible ; requête refusée");
        }
    }
}
