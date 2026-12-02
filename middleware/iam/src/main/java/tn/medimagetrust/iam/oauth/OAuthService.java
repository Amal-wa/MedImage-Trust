package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.TokenRevocationList;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.InvalidTokenException;
import tn.medimagetrust.iam.keys.SigningKeyProvider;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * OAuth 2.1 avec PKCE pour le client public unique (la PWA) : code d'autorisation, échange, rafraîchissement par
 * rotation, révocation (RFC 7009) et ré-authentification.
 *
 * <ul>
 *   <li>Code d'autorisation : 256 bits, usage unique, 60 s, stocké en SHA-256, lié au client, à la
 *       {@code redirect_uri} (égalité exacte) et au challenge {@code S256}. Un code rejoué est refusé et révoque tout ce
 *       qu'il a émis (RFC 9700 §2.1.2).</li>
 *   <li>Jeton de rafraîchissement : opaque, 256 bits, stocké en SHA-256, rotation à chaque usage ; réutilisation d'un
 *       ancien jeton : toute la famille est révoquée, avec les jetons d'accès qu'elle a émis (RFC 9700 §4.14.2).
 *       Famille fermée après 15 min d'inactivité et 8 h au plus (dossier v2.6).</li>
 *   <li>Erreurs au format RFC 6749 §5.2, sans détail qui distingue les causes d'un même refus.</li>
 * </ul>
 */
public final class OAuthService {

    /** Durée de vie d'un code d'autorisation. */
    public static final Duration CODE_TTL = Duration.ofSeconds(60);

    private static final Pattern OPAQUE = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Pattern STATE = Pattern.compile("[A-Za-z0-9._~-]{16,128}");

    /** Paramètres de {@code POST /oauth/authorize}. */
    public record AuthorizeRequest(String responseType, String clientId, String redirectUri, String state,
                                   String codeChallenge, String codeChallengeMethod, String login,
                                   String password, String totp, String recoveryCode) {
        @Override
        public String toString() {
            return "AuthorizeRequest[valeurs masquées]";
        }
    }

    /** Résultat de {@code /oauth/authorize}. */
    public sealed interface AuthorizeResult {
        /** Succès : redirection 303 vers la {@code redirect_uri} avec {@code code}, {@code state} et {@code iss}. */
        record Redirect(String location) implements AuthorizeResult {
            @Override
            public String toString() {
                return "Redirect[code masqué]";
            }
        }

        /** Refus : erreur OAuth en JSON. */
        record Error(OAuthError error) implements AuthorizeResult {
        }

        /** Trop d'échecs depuis cette adresse : 429. */
        record Throttled(Duration retryAfter) implements AuthorizeResult {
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

    private final OAuthSettings settings;
    private final IamStore store;
    private final LoginService login;
    private final TokenIssuer issuer;
    private final SigningKeyProvider keys;
    private final TokenRevocationList revocations;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;
    private final SecureRandom random;

    public OAuthService(OAuthSettings settings, IamStore store, LoginService login, TokenIssuer issuer,
                        SigningKeyProvider keys, TokenRevocationList revocations,
                        Supplier<Optional<AuditSink>> audit, Clock clock, SecureRandom random) {
        this.settings = Objects.requireNonNull(settings, "settings");
        this.store = Objects.requireNonNull(store, "store");
        this.login = Objects.requireNonNull(login, "login");
        this.issuer = Objects.requireNonNull(issuer, "issuer");
        this.keys = Objects.requireNonNull(keys, "keys");
        this.revocations = Objects.requireNonNull(revocations, "revocations");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
    }

    public OAuthSettings settings() {
        return settings;
    }

    // ----------------------------------------------------------------- /oauth/authorize

    /** Vérifie le client, les paramètres PKCE et l'identification, puis émet un code d'autorisation. */
    public AuthorizeResult authorize(AuthorizeRequest r, String clientIp) {
        if (!settings.clientId().equals(r.clientId()) || r.redirectUri() == null
                || !settings.redirectUris().contains(r.redirectUri())) {
            return new AuthorizeResult.Error(OAuthError.INVALID_REQUEST); // jamais de redirection non vérifiée
        }
        if (!"code".equals(r.responseType()) || !Pkce.S256.equals(r.codeChallengeMethod())
                || !Pkce.isChallenge(r.codeChallenge()) || r.state() == null || !STATE.matcher(r.state()).matches()) {
            return new AuthorizeResult.Error(OAuthError.INVALID_REQUEST);
        }
        LoginService.Result result = login.login(r.login(), r.password(), r.totp(), r.recoveryCode(), clientIp);
        return switch (result) {
            case LoginService.Result.IpThrottled t -> new AuthorizeResult.Throttled(t.retryAfter());
            case LoginService.Result.Refused x -> new AuthorizeResult.Error(OAuthError.ACCESS_DENIED);
            case LoginService.Result.Unavailable x -> new AuthorizeResult.Error(OAuthError.TEMPORARILY_UNAVAILABLE);
            case LoginService.Result.Success s -> {
                String code = issuer.randomId(32);
                Instant now = clock.instant();
                store.insertAuthCode(new IamStore.AuthCode(sha256(code), s.account().id(), r.clientId(),
                        r.redirectUri(), r.codeChallenge(), s.authTime(), s.amr(), now.plus(CODE_TTL), null, null,
                        null, null));
                yield new AuthorizeResult.Redirect(r.redirectUri() + (r.redirectUri().contains("?") ? "&" : "?")
                        + "code=" + code + "&state=" + enc(r.state()) + "&iss=" + enc(settings.issuer()));
            }
        };
    }

    // ----------------------------------------------------------------- /oauth/token

    /** {@code grant_type=authorization_code} : code, {@code redirect_uri}, client et {@code code_verifier}. */
    public TokenResult exchange(String clientId, String code, String redirectUri, String codeVerifier) {
        if (!settings.clientId().equals(clientId)) {
            return new TokenResult.Error(OAuthError.INVALID_CLIENT);
        }
        if (code == null || !OPAQUE.matcher(code).matches() || !Pkce.isVerifier(codeVerifier)
                || redirectUri == null) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        Instant now = clock.instant();
        byte[] hash = sha256(code);
        IamStore.CodeUse use = store.consumeAuthCode(hash, now);
        if (use instanceof IamStore.CodeUse.Replayed replayed) {
            revokeIssuedBy(replayed.code());
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        if (!(use instanceof IamStore.CodeUse.Fresh fresh)) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        IamStore.AuthCode c = fresh.code();
        boolean valid = now.isBefore(c.expiresAt()) & c.clientId().equals(clientId)
                & c.redirectUri().equals(redirectUri) & Pkce.matches(codeVerifier, c.codeChallenge());
        if (!valid) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        Optional<Account> account = store.findAccount(c.accountId());
        if (account.isEmpty()) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        UUID family = UUID.randomUUID();
        Tokens tokens = newTokens(account.get(), family, c.authTime(), c.amr(), now,
                c.authTime().plus(settings.refreshMax()));
        store.recordCodeIssue(hash, family, tokens.access().jti(), tokens.access().expiresAt());
        return new TokenResult.Issued(tokens);
    }

    /** {@code grant_type=refresh_token} : jeton du cookie {@code __Host-mit-refresh}, rotation. */
    public TokenResult refresh(String clientId, String refreshToken) {
        if (!settings.clientId().equals(clientId)) {
            return new TokenResult.Error(OAuthError.INVALID_CLIENT);
        }
        if (refreshToken == null || !OPAQUE.matcher(refreshToken).matches()) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        Instant now = clock.instant();
        IamStore.RefreshUse use = store.useRefreshToken(sha256(refreshToken), now);
        if (use instanceof IamStore.RefreshUse.Reused reused) {
            revokeFamily(reused.token().familyId(), reused.token().accountId(), "refresh_reuse");
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        if (!(use instanceof IamStore.RefreshUse.Fresh fresh)) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        IamStore.RefreshToken t = fresh.token();
        if (!now.isBefore(t.expiresAt()) || !now.isBefore(t.familyExpiresAt()) || !t.clientId().equals(clientId)) {
            revokeFamily(t.familyId(), t.accountId(), "refresh_expired");
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        Optional<Account> account = store.findAccount(t.accountId());
        if (account.isEmpty()) {
            return new TokenResult.Error(OAuthError.INVALID_GRANT);
        }
        return new TokenResult.Issued(newTokens(account.get(), t.familyId(), t.authTime(), t.amr(), now,
                t.familyExpiresAt()));
    }

    // ----------------------------------------------------------------- révocation et déconnexion

    /**
     * Révoque le jeton d'accès présenté (son {@code jti}, jusqu'à son expiration) et la famille du jeton de
     * rafraîchissement ; événement {@code TOKEN_REVOKED} (chaîne : {@code LOGOUT}).
     *
     * @return faux si une révocation n'a pas pu être écrite (l'appelant répond 503 : rien n'est annoncé à tort)
     */
    public boolean revoke(String bearerToken, String refreshToken) {
        Instant now = clock.instant();
        String actor = null;
        try {
            if (bearerToken != null) {
                Optional<AccessTokenClaims> claims = verifyIamToken(bearerToken);
                if (claims.isPresent()) {
                    revocations.revoke(claims.get().jti(), claims.get().exp());
                    actor = claims.get().sub();
                }
            }
            if (refreshToken != null && OPAQUE.matcher(refreshToken).matches()) {
                IamStore.RefreshUse use = store.useRefreshToken(sha256(refreshToken), now);
                IamStore.RefreshToken t = switch (use) {
                    case IamStore.RefreshUse.Fresh f -> f.token();
                    case IamStore.RefreshUse.Reused r -> r.token();
                    case IamStore.RefreshUse.Unknown u -> null;
                };
                if (t != null) {
                    for (IamStore.IssuedAccess a : store.revokeFamily(t.familyId(), now)) {
                        revocations.revoke(a.jti(), a.exp());
                    }
                    actor = actor == null ? t.accountId().toString() : actor;
                }
            }
        } catch (RuntimeException e) {
            return false;
        }
        return Audit.record(audit.get(), AuditEvent.of(AuditEventType.TOKEN_REVOKED, actor, null,
                AuditOutcome.SUCCESS, "logout", clock));
    }

    /**
     * {@code POST /reauth} : mot de passe et second facteur du compte du jeton, puis nouveau jeton d'accès avec
     * {@code auth_time} à jour. L'ancien jeton est révoqué.
     */
    public TokenResult reauthenticate(AccessTokenClaims current, String password, String totp,
                                      String recoveryCode, String clientIp) {
        UUID id;
        try {
            id = UUID.fromString(current.sub());
        } catch (IllegalArgumentException e) {
            return new TokenResult.Error(OAuthError.ACCESS_DENIED);
        }
        LoginService.Result r = login.reauthenticate(id, password, totp, recoveryCode, clientIp);
        return switch (r) {
            case LoginService.Result.IpThrottled t -> new TokenResult.Throttled(t.retryAfter());
            case LoginService.Result.Refused x -> new TokenResult.Error(OAuthError.ACCESS_DENIED);
            case LoginService.Result.Unavailable x -> new TokenResult.Error(OAuthError.TEMPORARILY_UNAVAILABLE);
            case LoginService.Result.Success s -> {
                TokenIssuer.Issued issued = issuer.issue(s.account(), s.authTime(), s.amr());
                revocations.revoke(current.jti(), current.exp());
                yield new TokenResult.Issued(new Tokens(issued, null, null));
            }
        };
    }

    /** Jeton d'accès émis par iam, vérifié avec ses propres clés publiées ; vide s'il est invalide. */
    public Optional<AccessTokenClaims> verifyIamToken(String token) {
        Instant now = clock.instant();
        AccessTokenVerifier verifier = new AccessTokenVerifier(settings.issuer(), OAuthSettings.IAM_AUDIENCE,
                pid -> keys.find(pid, now), revocations::isRevoked, clock);
        try {
            return Optional.of(verifier.verify(token));
        } catch (InvalidTokenException e) {
            return Optional.empty();
        }
    }

    // ----------------------------------------------------------------- outils

    private Tokens newTokens(Account account, UUID family, Instant authTime, List<String> amr, Instant now,
                             Instant familyExpiresAt) {
        TokenIssuer.Issued access = issuer.issue(account, authTime, amr);
        String refresh = issuer.randomId(32);
        Instant idle = now.plus(settings.refreshIdle());
        Instant expires = idle.isBefore(familyExpiresAt) ? idle : familyExpiresAt;
        byte[] hash = sha256(refresh);
        store.insertRefreshToken(new IamStore.RefreshToken(hash, family, account.id(), settings.clientId(), authTime,
                amr, now, expires, familyExpiresAt, null, null, null, null));
        store.recordRefreshAccess(hash, access.jti(), access.expiresAt());
        return new Tokens(access, refresh, familyExpiresAt);
    }

    /** Code rejoué : la famille qu'il a créée et le jeton d'accès qu'il a émis sont révoqués. */
    private void revokeIssuedBy(IamStore.AuthCode code) {
        if (code.accessJti() != null && code.accessExp() != null) {
            revocations.revoke(code.accessJti(), code.accessExp());
        }
        if (code.familyId() != null) {
            revokeFamily(code.familyId(), code.accountId(), "code_replay");
        } else {
            Audit.record(audit.get(), AuditEvent.of(AuditEventType.TOKEN_REVOKED, code.accountId().toString(), null,
                    AuditOutcome.SUCCESS, "code_replay", clock));
        }
    }

    private void revokeFamily(UUID family, UUID account, String reason) {
        for (IamStore.IssuedAccess a : store.revokeFamily(family, clock.instant())) {
            revocations.revoke(a.jti(), a.exp());
        }
        Audit.record(audit.get(), AuditEvent.of(AuditEventType.TOKEN_REVOKED, account.toString(), null,
                AuditOutcome.SUCCESS, reason, clock));
    }

    /** SHA-256 de la valeur ASCII d'un code ou d'un jeton opaque (seul ce condensat est stocké). */
    static byte[] sha256(String opaque) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(opaque.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible");
        }
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
