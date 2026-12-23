package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.TokenRevocationList;
import tn.medimagetrust.common.security.UsedTokenList;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.InvalidTokenException;
import tn.medimagetrust.iam.keys.SigningKeyProvider;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * OAuth 2.1 avec PKCE pour le client public unique (la PWA) : code d'autorisation, échange, rafraîchissement par
 * rotation, révocation (RFC 7009) et ré-authentification. <b>Sans état</b> : deux instances d'iam sur la même base
 * et les mêmes clés sont interchangeables.
 *
 * <ul>
 *   <li>Code d'autorisation : PASETO {@code v4.local} ({@link GrantTokens}), 60 s, lié au client et à la
 *       {@code redirect_uri} (assertion implicite et revendications) et au challenge {@code S256}. Usage unique : son
 *       {@code jti} est inscrit dans la liste partagée ({@code revoked_token}) au premier échange ; un {@code jti}
 *       déjà inscrit est un rejeu : la famille {@code fam} que le code a ouverte est inscrite à son tour, et tout
 *       jeton de cette famille est refusé (RFC 9700 §2.1.2).</li>
 *   <li>Jeton de rafraîchissement : PASETO {@code v4.local}, rotation à chaque usage, même règle d'usage unique ;
 *       réutilisation d'un ancien jeton : la famille est inscrite, avec les jetons d'accès qui la portent
 *       (RFC 9700 §4.14.2). 15 min d'inactivité, 8 h au plus après la connexion (dossier v2.6).</li>
 *   <li>Seule donnée côté serveur pour ces jetons : la liste partagée, purgée de ses entrées expirées.</li>
 *   <li>Erreurs au format RFC 6749 §5.2, sans détail qui distingue les causes d'un même refus.</li>
 * </ul>
 *
 * <p><b>Multi-tenant.</b> Le tenant d'une connexion est le paramètre {@code tenant} de {@code /oauth/authorize}
 * (vérifié par {@link LoginService} : inconnu, suspendu ou compte d'un autre tenant donnent le même refus générique).
 * Ensuite il vient seulement du {@code tid} authentifié : celui du code, du jeton de rafraîchissement ou du jeton
 * d'accès, jamais d'un autre paramètre. Usage unique, familles et révocations sont propres au tenant (clé
 * {@code (tenant_id, jti)} de {@code revoked_token}) ; le tenant doit encore être actif à l'échange, au
 * rafraîchissement et à la ré-authentification.</p>
 *
 * <p><b>Décision à refus par défaut</b> (comme {@code AuthenticationFilter} de core). Chaque point d'entrée calcule
 * tous ses contrôles, sans retour anticipé qui en saute un, puis une seule variable de décision, initialisée au
 * refus. Seul le chemin où tout est valide la passe à l'accord ; le code ou les jetons ne sont émis qu'ensuite, hors
 * de toute condition sur la requête ({@code issueCode}, {@code issueTokens}). À {@code /oauth/authorize}, la
 * connexion est toujours vérifiée (Argon2id une fois), même si le client, la {@code redirect_uri} ou PKCE sont
 * invalides ; la redirection utilise la {@code redirect_uri} enregistrée dans la configuration, jamais la valeur
 * reçue. Un refus y est aussi renvoyé ({@code error}, {@code state}, {@code iss}) quand le client et la
 * {@code redirect_uri} sont enregistrés ; sinon il reste en JSON, sans redirection. À {@code /oauth/token}, un code ou un jeton de rafraîchissement authentique est toujours inscrit comme
 * utilisé : un essai invalide (mauvais {@code code_verifier}, autre client) le rend inutilisable ; un jeton authentique
 * qui n'aboutit pas à une émission fait révoquer sa famille, même rejoué après la purge de son {@code jti}.</p>
 */
public final class OAuthService {

    /** Durée de vie d'un code d'autorisation. */
    public static final Duration CODE_TTL = Duration.ofSeconds(60);

    private static final Pattern STATE = Pattern.compile("[A-Za-z0-9._~-]{16,128}");

    /** Paramètres de {@code POST /oauth/authorize}. */
    public record AuthorizeRequest(String responseType, String clientId, String redirectUri, String state,
                                   String codeChallenge, String codeChallengeMethod, String tenant, String login,
                                   String password, String totp, String recoveryCode) {
        @Override
        public String toString() {
            return "AuthorizeRequest[valeurs masquées]";
        }
    }

    /** Résultat de {@code /oauth/authorize}. */
    public sealed interface AuthorizeResult {
        /**
         * Succès : redirection 303 vers la {@code redirect_uri} <b>enregistrée</b> ({@code registeredRedirectUri}, valeur
         * de la configuration, jamais la chaîne reçue), avec les paramètres {@code code}, {@code state} et {@code iss}
         * (dans cet ordre). L'URL est construite et encodée par la couche HTTP (une seule fonction), pas ici.
         */
        record Redirect(String registeredRedirectUri, Map<String, String> params) implements AuthorizeResult {
            public Redirect {
                params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
            }

            @Override
            public String toString() {
                return "Redirect[code masqué]";
            }
        }

        /**
         * Refus sans redirection : erreur OAuth en JSON, affichée par iam. Seulement quand le client ou la
         * {@code redirect_uri} ne sont pas enregistrés (RFC 6749 §4.1.2.1 : jamais de redirection non vérifiée).
         */
        record Error(OAuthError error) implements AuthorizeResult {
        }

        /** Trop d'échecs depuis cette adresse, client ou {@code redirect_uri} non enregistrés : 429. */
        record Throttled(Duration retryAfter) implements AuthorizeResult {
        }

        /**
         * Refus avec client et {@code redirect_uri} enregistrés : redirection 303 vers la {@code redirect_uri} de la
         * configuration avec {@code error}, {@code state} (s'il est bien formé) et {@code iss} (RFC 6749 §4.1.2.1,
         * RFC 9207). {@code retryAfter} : délai du ralentissement par adresse, sinon null.
         */
        record ErrorRedirect(String registeredRedirectUri, Map<String, String> params, OAuthError error,
                             Duration retryAfter) implements AuthorizeResult {
            public ErrorRedirect {
                params = Collections.unmodifiableMap(new LinkedHashMap<>(params));
            }
        }
    }

    /** Jetons émis. */
    public record Tokens(TokenIssuer.Issued access, String refreshToken, Instant refreshExpiresAt) {
        @Override
        public String toString() {
            return "Tokens[jetons masqués]";
        }
    }

    /** Résultat de {@code /oauth/token} et de {@code /reauth}. */
    public sealed interface TokenResult {
        record Issued(Tokens tokens) implements TokenResult {
        }

        record Error(OAuthError error) implements TokenResult {
        }

        record Throttled(Duration retryAfter) implements TokenResult {
        }
    }

    /** Décision de {@code /oauth/authorize} : refus (par défaut) ou accord, seul porteur de ce qu'il faut émettre. */
    private sealed interface CodeDecision {
        record Refuse(AuthorizeResult result) implements CodeDecision {
        }

        /** Connexion réussie ; {@code redirect_uri} prise dans la configuration. */
        record Grant(LoginService.Result.Success login, String redirectUri) implements CodeDecision {
        }
    }

    /** Décision de {@code /oauth/token} : refus (par défaut) ou accord, seul porteur de ce qu'il faut émettre. */
    private sealed interface TokenDecision {
        record Refuse(TokenResult result) implements TokenDecision {
        }

        /** Code d'autorisation valide : il ouvre sa famille. */
        record FromCode(Account account, GrantTokens.Code code) implements TokenDecision {
        }

        /** Jeton de rafraîchissement valide : rotation dans la même famille. */
        record FromRefresh(Account account, GrantTokens.Refresh token) implements TokenDecision {
        }
    }

    private final OAuthSettings settings;
    private final IamStore store;
    private final LoginService login;
    private final TokenIssuer issuer;
    private final GrantTokens grants;
    private final SigningKeyProvider keys;
    private final TokenRevocationList revocations;
    private final UsedTokenList used;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    public OAuthService(OAuthSettings settings, IamStore store, LoginService login, TokenIssuer issuer,
                        GrantTokens grants, SigningKeyProvider keys, TokenRevocationList revocations,
                        UsedTokenList used, Supplier<Optional<AuditSink>> audit, Clock clock) {
        this.settings = Objects.requireNonNull(settings, "settings");
        this.store = Objects.requireNonNull(store, "store");
        this.login = Objects.requireNonNull(login, "login");
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.grants = Objects.requireNonNull(grants, "grants");
        this.keys = Objects.requireNonNull(keys, "keys");
        this.revocations = Objects.requireNonNull(revocations, "revocations");
        this.used = Objects.requireNonNull(used, "used");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public OAuthSettings settings() {
        return settings;
    }

    // ----------------------------------------------------------------- /oauth/authorize

    /**
     * Vérifie le client, les paramètres PKCE et l'identification, puis émet un code d'autorisation. Tous les contrôles
     * sont faits ; la connexion est vérifiée même si la requête est invalide (sans consommer le second facteur).
     */
    public AuthorizeResult authorize(AuthorizeRequest r, String clientIp) {
        // Registre des clients, recherche par client_id ; puis redirect_uri enregistrée de ce client (valeur de la
        // configuration, jamais celle reçue), vide si la valeur reçue n'en est pas une, caractère pour caractère.
        Optional<OAuthSettings.RegisteredClient> client = settings.client(r.clientId());
        boolean clientOk = client.isPresent();
        Optional<String> redirect = client.flatMap(c -> c.registeredRedirect(r.redirectUri()));
        boolean pkceOk = "code".equals(r.responseType()) & Pkce.S256.equals(r.codeChallengeMethod())
                & Pkce.isChallenge(r.codeChallenge());
        // Seule source du state renvoyé dans une redirection : la valeur validée, jamais r.state() directement.
        Optional<String> state = parseState(r.state());
        boolean stateOk = state.isPresent();
        // Client et redirect_uri enregistrés : un refus peut être renvoyé au client par redirection.
        boolean redirectable = clientOk & redirect.isPresent();
        boolean admissible = redirectable & pkceOk & stateOk;

        LoginService.Result result = login.login(r.tenant(), r.login(), r.password(), r.totp(), r.recoveryCode(),
                clientIp, admissible);

        CodeDecision decision = new CodeDecision.Refuse(new AuthorizeResult.Error(OAuthError.ACCESS_DENIED));
        switch (result) {
            case LoginService.Result.IpThrottled t ->
                    decision = new CodeDecision.Refuse(new AuthorizeResult.Throttled(t.retryAfter()));
            case LoginService.Result.Unavailable x ->
                    decision = new CodeDecision.Refuse(new AuthorizeResult.Error(OAuthError.TEMPORARILY_UNAVAILABLE));
            case LoginService.Result.Refused x -> {
                // refus par défaut
            }
            case LoginService.Result.Success s -> decision = new CodeDecision.Grant(s, redirect.orElse(null));
        }
        if (!admissible) {
            // jamais de redirection non vérifiée, même si la connexion avait réussi
            decision = new CodeDecision.Refuse(new AuthorizeResult.Error(OAuthError.INVALID_REQUEST));
        }
        return switch (decision) {
            case CodeDecision.Grant g -> issueCode(g, r, state.orElseThrow());
            case CodeDecision.Refuse x -> redirectable
                    ? errorRedirect(redirect.orElseThrow(), x.result(), state.orElse(null))
                    : x.result();
        };
    }

    /**
     * Refus renvoyé au client (RFC 6749 §4.1.2.1) : même code d'erreur qu'en JSON, aucun détail. Le ralentissement
     * par adresse devient {@code temporarily_unavailable}, avec son délai. Le {@code state} n'est repris que s'il est
     * bien formé.
     */
    private AuthorizeResult errorRedirect(String redirectUri, AuthorizeResult refusal, String state) {
        OAuthError error;
        Duration retryAfter = null;
        switch (refusal) {
            case AuthorizeResult.Error e -> error = e.error();
            case AuthorizeResult.Throttled t -> {
                error = OAuthError.TEMPORARILY_UNAVAILABLE;
                retryAfter = t.retryAfter();
            }
            case AuthorizeResult.ErrorRedirect e -> {
                return e;
            }
            case AuthorizeResult.Redirect x -> throw new IllegalStateException("redirection de succès dans un refus");
        }
        Map<String, String> params = new LinkedHashMap<>();
        params.put("error", error.code());
        if (state != null) {
            params.put("state", state);
        }
        params.put("iss", settings.issuer());
        return new AuthorizeResult.ErrorRedirect(redirectUri, params, error, retryAfter);
    }

    /**
     * {@code state} reçu, rendu seulement s'il a la forme permise ({@code [A-Za-z0-9._~-]{16,128}} : caractères non
     * réservés d'une URL, aucun séparateur) ; vide sinon. C'est la seule source du {@code state} renvoyé.
     */
    public static Optional<String> parseState(String received) {
        if (received != null && STATE.matcher(received).matches()) {
            return Optional.of(received);
        }
        return Optional.empty();
    }

    /** Émission du code : seulement après une décision d'accord (requête admissible, donc state validé). */
    private AuthorizeResult issueCode(CodeDecision.Grant g, AuthorizeRequest r, String state) {
        LoginService.Result.Success s = g.login();
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        String code = grants.sealCode(new GrantTokens.Code(s.account().tenant().toString(), s.account().id(),
                settings.clientId(),
                g.redirectUri(), r.codeChallenge(), issuer.randomId(16), issuer.randomId(16), s.authTime(), s.amr(),
                now, now.plus(CODE_TTL)));
        Map<String, String> params = new LinkedHashMap<>();
        params.put("code", code);
        params.put("state", state);
        params.put("iss", settings.issuer());
        return new AuthorizeResult.Redirect(g.redirectUri(), params);
    }

    // ----------------------------------------------------------------- /oauth/token

    /**
     * {@code grant_type=authorization_code} : code, {@code redirect_uri}, client et {@code code_verifier}. Un code
     * authentique est toujours inscrit comme utilisé, même si le {@code code_verifier} est faux ; s'il n'aboutit pas à
     * une émission, sa famille est révoquée. Ainsi un code déjà échangé, rejoué après la purge de son {@code jti}
     * (expiration + 1 min), révoque encore la famille qu'il a ouverte (expiré, donc refusé ; famille inscrite).
     */
    public TokenResult exchange(String clientId, String code, String redirectUri, String codeVerifier) {
        return exchange(clientId, code, redirectUri, codeVerifier, null);
    }

    /** Comme {@link #exchange(String, String, String, String)}, avec l'adresse du client pour le journal des refus. */
    public TokenResult exchange(String clientId, String code, String redirectUri, String codeVerifier,
                                String clientIp) {
        Instant now = clock.instant();
        boolean clientOk = settings.clientId().equals(clientId);
        // Tenant : seulement celui du code authentique (tid contrôlé à l'ouverture).
        Optional<GrantTokens.Code> opened = grants.openCode(code, clientId, redirectUri)
                .filter(c -> TenantIds.isTenant(c.tid()));
        UUID tenant = opened.map(c -> UUID.fromString(c.tid())).orElse(null);
        // Usage unique : inscrit avant toute autre vérification (jamais sauté pour un code authentique).
        boolean fresh = opened.isPresent() && used.markUsed(tenant, opened.get().jti(), opened.get().exp());

        TokenDecision decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_GRANT));
        RefusalReason reason = opened.isPresent() ? RefusalReason.CODE_REPLAY : RefusalReason.BAD_CODE;
        if (opened.isPresent() && !fresh) {
            GrantTokens.Code c = opened.get();
            // rejeu : la famille ouverte par le code
            revokeFamily(tenant, c.fam(), c.sub(), c.authTime(), "code_replay");
        } else if (fresh) {
            GrantTokens.Code c = opened.get();
            boolean familyRevoked = revocations.isRevoked(tenant, c.fam()); // liste illisible : vrai (échec fermé)
            boolean expired = !now.isBefore(c.exp());
            boolean sameClient = c.clientId().equals(clientId);
            boolean sameRedirect = c.redirectUri().equals(redirectUri);
            boolean verifierOk = Pkce.matches(codeVerifier, c.codeChallenge());
            boolean tenantOk = tenantActive(tenant);
            boolean valid = clientOk & !expired & sameClient & sameRedirect & verifierOk & tenantOk & !familyRevoked;
            Optional<Account> account = store.findAccount(tenant, c.sub());
            boolean accountOk = account.isPresent() && account.get().allowsSession(c.authTime());
            if (valid & accountOk) {
                decision = new TokenDecision.FromCode(account.get(), c);
            } else if (!familyRevoked) {
                // code authentique refusé (expiré, rejoué après purge, mauvais code_verifier, tenant suspendu, compte
                // désactivé…) : famille inscrite
                revokeFamily(tenant, c.fam(), c.sub(), c.authTime(), "code_rejected");
            }
            reason = expired ? RefusalReason.CODE_EXPIRED : !sameClient ? RefusalReason.BAD_CLIENT
                    : !sameRedirect ? RefusalReason.REDIRECT_MISMATCH : !verifierOk ? RefusalReason.BAD_VERIFIER
                    : !tenantOk ? RefusalReason.TENANT_SUSPENDED : familyRevoked ? RefusalReason.FAMILY_REVOKED
                    : accountRefusal(account);
        }
        if (!clientOk) {
            decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_CLIENT));
            reason = RefusalReason.BAD_CLIENT;
        }
        if (decision instanceof TokenDecision.Refuse) {
            tokenRefused(reason, tenant, opened.map(c -> c.sub().toString()).orElse(null), clientIp);
        }
        return issueTokens(decision, now);
    }

    /** Raison d'un refus dû au compte : introuvable, désactivé, à activer, ou session fermée. */
    private static RefusalReason accountRefusal(Optional<Account> account) {
        return account.isEmpty() ? RefusalReason.UNKNOWN_ACCOUNT
                : account.get().disabled() ? RefusalReason.ACCOUNT_DISABLED
                : !account.get().activated() ? RefusalReason.ACCOUNT_PENDING : RefusalReason.SESSION_CLOSED;
    }

    /**
     * {@code grant_type=refresh_token} : jeton du cookie {@code __Host-mit-refresh}, rotation. Un jeton échangé est inscrit comme
     * utilisé : le représenter est une réutilisation, donc un vol possible. Un jeton authentique mais refusé (hors délai, autre
     * client, compte désactivé…) révoque sa famille, sans être inscrit : son retour n'est pas un vol.
     */
    public TokenResult refresh(String clientId, String refreshToken) {
        return refresh(clientId, refreshToken, null);
    }

    /** Comme {@link #refresh(String, String)}, avec l'adresse du client pour le journal des refus. */
    public TokenResult refresh(String clientId, String refreshToken, String clientIp) {
        Instant now = clock.instant();
        boolean clientOk = settings.clientId().equals(clientId);
        Optional<GrantTokens.Refresh> opened = grants.openRefresh(refreshToken)
                .filter(t -> TenantIds.isTenant(t.tid()));
        UUID tenant = opened.map(t -> UUID.fromString(t.tid())).orElse(null);

        TokenDecision decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_GRANT));
        RefusalReason reason = refreshToken == null ? RefusalReason.NO_REFRESH : RefusalReason.BAD_REFRESH;
        if (opened.isPresent()) {
            GrantTokens.Refresh t = opened.get();
            boolean familyRevoked = revocations.isRevoked(tenant, t.fam()); // liste illisible : vrai (échec fermé)
            boolean inTime = now.isBefore(t.exp()) && now.isBefore(t.authTime().plus(settings.refreshMax()));
            boolean sameClient = t.clientId().equals(clientId);
            boolean tenantOk = tenantActive(tenant);
            boolean valid = clientOk & inTime & sameClient & tenantOk & !familyRevoked;
            Optional<Account> account = store.findAccount(tenant, t.sub());
            boolean accountOk = account.isPresent() && account.get().allowsSession(t.authTime());
            boolean admissible = valid & accountOk;
            // Inscrit comme utilisé seulement s'il est échangé. Un jeton refusé ne l'est jamais : sa famille est révoquée, et le
            // représenter n'est pas une réutilisation. Un jeton déjà échangé en reste une, même compte désactivé.
            boolean replayed = admissible ? !used.markUsed(tenant, t.jti(), t.exp())
                    : revocations.isRevoked(tenant, t.jti());
            if (replayed) {
                revokeFamily(tenant, t.fam(), t.sub(), t.authTime(), "refresh_reuse");
                reason = RefusalReason.REFRESH_REUSE;
            } else if (admissible) {
                decision = new TokenDecision.FromRefresh(account.get(), t);
            } else {
                if (!familyRevoked) {
                    // jeton authentique refusé (hors délai, autre client, compte absent ou désactivé…) : famille
                    revokeFamily(tenant, t.fam(), t.sub(), t.authTime(), valid ? "refresh_rejected" : "refresh_expired");
                }
                reason = !inTime ? RefusalReason.REFRESH_EXPIRED : !sameClient ? RefusalReason.BAD_CLIENT
                        : !tenantOk ? RefusalReason.TENANT_SUSPENDED : familyRevoked && accountOk ? RefusalReason.FAMILY_REVOKED
                        : accountRefusal(account);
            }
        }
        if (!clientOk) {
            decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_CLIENT));
            reason = RefusalReason.BAD_CLIENT;
        }
        if (decision instanceof TokenDecision.Refuse) {
            tokenRefused(reason, tenant, opened.map(t -> t.sub().toString()).orElse(null), clientIp);
        }
        return issueTokens(decision, now);
    }

    /**
     * Refus de {@code /oauth/token} écrit côté serveur (journal et audit, {@link RefusalLog}) ; chaîne du tenant du
     * code ou du jeton s'il est actif, sinon de la plateforme. La réponse au client ne change pas.
     */
    void tokenRefused(RefusalReason reason, UUID tenant, String actor, String clientIp) {
        UUID chain = tenant != null && tenantActive(tenant) ? tenant : null;
        refusals().refused(RefusalLog.Endpoint.TOKEN, reason, chain, tenant == null ? null : tenant.toString(), null,
                actor, clientIp);
    }

    /** Journal des refus d'iam ({@link RefusalLog}). */
    public RefusalLog refusals() {
        return login.refusals();
    }

    /** Émission des jetons : seulement pour une décision d'accord ; un refus est rendu tel quel. */
    private TokenResult issueTokens(TokenDecision decision, Instant now) {
        return switch (decision) {
            case TokenDecision.Refuse x -> x.result();
            case TokenDecision.FromCode g -> new TokenResult.Issued(newTokens(g.account(), g.code().fam(),
                    g.code().authTime(), g.code().amr(), now));
            case TokenDecision.FromRefresh g -> new TokenResult.Issued(newTokens(g.account(), g.token().fam(),
                    g.token().authTime(), g.token().amr(), now));
        };
    }

    // ----------------------------------------------------------------- révocation et déconnexion

    /**
     * Inscription à écrire dans la liste partagée : tenant (celui du jeton authentique), identifiant ({@code jti} ou
     * famille) et fin de conservation.
     */
    private record Revocation(UUID tenant, String id, Instant until) {
    }

    /**
     * Révoque le jeton d'accès présenté (son {@code jti}, jusqu'à son expiration, et sa famille) et la famille du
     * jeton de rafraîchissement ; événement {@code TOKEN_REVOKED} (chaîne : {@code LOGOUT}).
     *
     * <p><b>Décision unique</b> : les deux jetons sont toujours vérifiés ({@code null}, vide, mal formé, expiré,
     * révoqué, autre clé : vide), puis la liste des inscriptions est calculée à partir des seuls jetons authentiques,
     * sans condition sur la présence de l'en-tête ou du cookie. Liste vide (rien d'authentique) : rien à révoquer,
     * aucun accès accordé ; réponse identique (RFC 7009 §2.2).</p>
     *
     * @return faux si une révocation n'a pas pu être écrite (l'appelant répond 503 : rien n'est annoncé à tort)
     */
    public boolean revoke(String bearerToken, String refreshToken) {
        String actor;
        UUID tenant;
        try {
            Optional<AccessTokenClaims> access = verifyIamToken(bearerToken);
            Optional<GrantTokens.Refresh> refresh = grants.openRefresh(refreshToken)
                    .filter(t -> TenantIds.isTenant(t.tid()));
            Optional<UUID> accessTenant = access.map(c -> UUID.fromString(c.tid()));
            Optional<UUID> refreshTenant = refresh.map(t -> UUID.fromString(t.tid()));
            List<Revocation> targets = Stream.of(
                            access.map(c -> new Revocation(accessTenant.orElseThrow(), c.jti(), c.exp())),
                            access.filter(c -> c.fam() != null).map(c -> new Revocation(accessTenant.orElseThrow(),
                                    c.fam(), familyEnd(Objects.requireNonNullElse(c.authTime(), c.iat())))),
                            refresh.map(t -> new Revocation(refreshTenant.orElseThrow(), t.fam(),
                                    familyEnd(t.authTime()))))
                    .flatMap(Optional::stream)
                    .toList();
            targets.forEach(r -> revocations.revoke(r.tenant(), r.id(), r.until()));
            actor = access.map(AccessTokenClaims::sub).or(() -> refresh.map(t -> t.sub().toString())).orElse(null);
            tenant = accessTenant.or(() -> refreshTenant).orElse(TenantIds.PLATFORM);
        } catch (RuntimeException e) {
            return false;
        }
        return Audit.record(audit.get(), AuditEvent.of(tenant, AuditEventType.TOKEN_REVOKED, actor, null,
                AuditOutcome.SUCCESS, "logout", clock));
    }

    /**
     * {@code POST /reauth} : mot de passe et second facteur du compte du jeton, puis nouveau jeton d'accès avec
     * {@code auth_time} à jour. L'ancien jeton est révoqué.
     */
    public TokenResult reauthenticate(AccessTokenClaims current, String password, String totp,
                                      String recoveryCode, String clientIp) {
        UUID id;
        UUID tenant;
        try {
            id = UUID.fromString(current.sub());
            tenant = UUID.fromString(current.tid()); // tid vérifié (AccessTokenClaims)
        } catch (IllegalArgumentException e) {
            return new TokenResult.Error(OAuthError.ACCESS_DENIED);
        }
        LoginService.Result r = login.reauthenticate(tenant, id, password, totp, recoveryCode, clientIp);
        return switch (r) {
            case LoginService.Result.IpThrottled t -> new TokenResult.Throttled(t.retryAfter());
            case LoginService.Result.Refused x -> new TokenResult.Error(OAuthError.ACCESS_DENIED);
            case LoginService.Result.Unavailable x -> new TokenResult.Error(OAuthError.TEMPORARILY_UNAVAILABLE);
            case LoginService.Result.Success s -> {
                TokenIssuer.Issued issued = issuer.issue(s.account(), s.authTime(), s.amr(), current.fam());
                revocations.revoke(tenant, current.jti(), current.exp());
                yield new TokenResult.Issued(new Tokens(issued, null, null));
            }
        };
    }

    /** Jeton d'accès émis par iam, vérifié avec ses propres clés publiées ; vide s'il est invalide. */
    public Optional<AccessTokenClaims> verifyIamToken(String token) {
        Instant now = clock.instant();
        AccessTokenVerifier verifier = AccessTokenVerifier.ofTenants(settings.issuer(), OAuthSettings.IAM_AUDIENCE,
                pid -> keys.find(pid, now), revocations.forVerifier(), clock);
        try {
            return Optional.of(verifier.verify(token));
        } catch (InvalidTokenException e) {
            return Optional.empty();
        }
    }

    // ----------------------------------------------------------------- outils

    private Tokens newTokens(Account account, String family, Instant authTime, List<String> amr, Instant now) {
        TokenIssuer.Issued access = issuer.issue(account, authTime, amr, family);
        Instant iat = now.truncatedTo(ChronoUnit.SECONDS);
        Instant familyExpiresAt = authTime.truncatedTo(ChronoUnit.SECONDS).plus(settings.refreshMax());
        Instant idle = iat.plus(settings.refreshIdle());
        Instant expires = idle.isBefore(familyExpiresAt) ? idle : familyExpiresAt;
        String refresh = grants.sealRefresh(new GrantTokens.Refresh(account.tenant().toString(), account.id(),
                settings.clientId(), family, issuer.randomId(16), authTime, amr, iat, expires));
        return new Tokens(access, refresh, familyExpiresAt);
    }

    /**
     * Inscription d'une famille : tout jeton qui la porte (rafraîchissement, accès) est refusé. Gardée jusqu'à la fin
     * possible de la famille, plus la durée de vie d'un jeton d'accès et la tolérance d'horloge.
     */
    private void revokeFamily(UUID tenant, String family, UUID account, Instant authTime, String reason) {
        revocations.revoke(tenant, family, familyEnd(authTime));
        Audit.record(audit.get(), AuditEvent.of(tenant, AuditEventType.TOKEN_REVOKED, account.toString(), null,
                AuditOutcome.SUCCESS, reason, clock));
    }

    /** Vrai si le tenant est au registre et actif ; registre illisible : exception (opération refusée). */
    private boolean tenantActive(UUID tenant) {
        return store.findTenant(tenant).map(IamStore.TenantInfo::active).orElse(false);
    }

    /** Fin de la famille ouverte à {@code authTime}, plus la durée de vie d'un jeton d'accès et la tolérance. */
    private Instant familyEnd(Instant authTime) {
        return authTime.plus(settings.refreshMax()).plus(AccessTokenVerifier.MAX_LIFETIME)
                .plus(AccessTokenVerifier.CLOCK_SKEW);
    }
}
