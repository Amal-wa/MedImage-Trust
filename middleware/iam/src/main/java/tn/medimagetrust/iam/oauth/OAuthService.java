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
 *
 * <p><b>Décision à refus par défaut</b> (comme {@code AuthenticationFilter} de core). Chaque point d'entrée calcule
 * tous ses contrôles, sans retour anticipé qui en saute un, puis une seule variable de décision, initialisée au
 * refus. Seul le chemin où tout est valide la passe à l'accord ; le code ou les jetons ne sont émis qu'ensuite, hors
 * de toute condition sur la requête ({@code issueCode}, {@code issueTokens}). À {@code /oauth/authorize}, la
 * connexion est toujours vérifiée (Argon2id une fois), même si le client, la {@code redirect_uri} ou PKCE sont
 * invalides ; la redirection utilise la {@code redirect_uri} enregistrée dans la configuration, jamais la valeur
 * reçue. À {@code /oauth/token}, le code ou le jeton de
 * rafraîchissement bien formé est toujours consommé : un essai invalide le rend inutilisable.</p>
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

        /** Code d'autorisation valide (le condensat sert à lier les jetons émis au code). */
        record FromCode(Account account, IamStore.AuthCode code, byte[] codeHash) implements TokenDecision {
        }

        /** Jeton de rafraîchissement valide : rotation dans la même famille. */
        record FromRefresh(Account account, IamStore.RefreshToken token) implements TokenDecision {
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

    /**
     * Vérifie le client, les paramètres PKCE et l'identification, puis émet un code d'autorisation. Tous les contrôles
     * sont faits ; la connexion est vérifiée même si la requête est invalide (sans consommer le second facteur).
     */
    public AuthorizeResult authorize(AuthorizeRequest r, String clientIp) {
        boolean clientOk = settings.clientId().equals(r.clientId());
        // Valeur de la configuration, jamais celle reçue ; vide si la redirect_uri n'est pas enregistrée telle quelle.
        Optional<String> redirect = registeredRedirect(r.redirectUri());
        boolean pkceOk = "code".equals(r.responseType()) & Pkce.S256.equals(r.codeChallengeMethod())
                & Pkce.isChallenge(r.codeChallenge());
        boolean stateOk = r.state() != null && STATE.matcher(r.state()).matches();
        boolean admissible = clientOk & redirect.isPresent() & pkceOk & stateOk;

        LoginService.Result result = login.login(r.login(), r.password(), r.totp(), r.recoveryCode(), clientIp,
                admissible);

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
            case CodeDecision.Grant g -> issueCode(g, r);
            case CodeDecision.Refuse x -> x.result();
        };
    }

    /** Émission du code : seulement après une décision d'accord. */
    private AuthorizeResult issueCode(CodeDecision.Grant g, AuthorizeRequest r) {
        LoginService.Result.Success s = g.login();
        String code = issuer.randomId(32);
        Instant now = clock.instant();
        store.insertAuthCode(new IamStore.AuthCode(sha256(code), s.account().id(), settings.clientId(),
                g.redirectUri(), r.codeChallenge(), s.authTime(), s.amr(), now.plus(CODE_TTL), null, null, null, null));
        return new AuthorizeResult.Redirect(g.redirectUri() + (g.redirectUri().contains("?") ? "&" : "?")
                + "code=" + code + "&state=" + enc(r.state()) + "&iss=" + enc(settings.issuer()));
    }

    /** {@code redirect_uri} de la configuration égale (caractère pour caractère) à la valeur reçue. */
    private Optional<String> registeredRedirect(String received) {
        for (String registered : settings.redirectUris()) {
            if (registered.equals(received)) {
                return Optional.of(registered);
            }
        }
        return Optional.empty();
    }

    // ----------------------------------------------------------------- /oauth/token

    /**
     * {@code grant_type=authorization_code} : code, {@code redirect_uri}, client et {@code code_verifier}. Un code bien
     * formé est toujours consommé, même si un autre paramètre est faux.
     */
    public TokenResult exchange(String clientId, String code, String redirectUri, String codeVerifier) {
        Instant now = clock.instant();
        boolean clientOk = settings.clientId().equals(clientId);
        boolean codeWellFormed = code != null && OPAQUE.matcher(code).matches();
        byte[] hash = sha256(codeWellFormed ? code : ""); // "" : aucun code stocké n'a ce condensat
        IamStore.CodeUse use = store.consumeAuthCode(hash, now); // jamais sauté

        TokenDecision decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_GRANT));
        switch (use) {
            case IamStore.CodeUse.Replayed replayed -> revokeIssuedBy(replayed.code());
            case IamStore.CodeUse.Unknown u -> {
                // refus par défaut
            }
            case IamStore.CodeUse.Fresh fresh -> {
                IamStore.AuthCode c = fresh.code();
                boolean valid = clientOk & now.isBefore(c.expiresAt()) & c.clientId().equals(clientId)
                        & c.redirectUri().equals(redirectUri) & Pkce.matches(codeVerifier, c.codeChallenge());
                Optional<Account> account = store.findAccount(c.accountId());
                if (valid & account.isPresent()) {
                    decision = new TokenDecision.FromCode(account.get(), c, hash);
                }
            }
        }
        if (!clientOk) {
            decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_CLIENT));
        }
        return issueTokens(decision, now);
    }

    /**
     * {@code grant_type=refresh_token} : jeton du cookie {@code __Host-mit-refresh}, rotation. Un jeton bien formé est
     * toujours utilisé ; présenté hors délai ou avec un autre client, sa famille est révoquée.
     */
    public TokenResult refresh(String clientId, String refreshToken) {
        Instant now = clock.instant();
        boolean clientOk = settings.clientId().equals(clientId);
        boolean tokenWellFormed = refreshToken != null && OPAQUE.matcher(refreshToken).matches();
        IamStore.RefreshUse use = store.useRefreshToken(sha256(tokenWellFormed ? refreshToken : ""), now);

        TokenDecision decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_GRANT));
        switch (use) {
            case IamStore.RefreshUse.Reused reused ->
                    revokeFamily(reused.token().familyId(), reused.token().accountId(), "refresh_reuse");
            case IamStore.RefreshUse.Unknown u -> {
                // refus par défaut
            }
            case IamStore.RefreshUse.Fresh fresh -> {
                IamStore.RefreshToken t = fresh.token();
                boolean valid = clientOk & now.isBefore(t.expiresAt()) & now.isBefore(t.familyExpiresAt())
                        & t.clientId().equals(clientId);
                Optional<Account> account = store.findAccount(t.accountId());
                if (!valid) {
                    revokeFamily(t.familyId(), t.accountId(), "refresh_expired");
                } else if (account.isPresent()) {
                    decision = new TokenDecision.FromRefresh(account.get(), t);
                }
            }
        }
        if (!clientOk) {
            decision = new TokenDecision.Refuse(new TokenResult.Error(OAuthError.INVALID_CLIENT));
        }
        return issueTokens(decision, now);
    }

    /** Émission des jetons : seulement pour une décision d'accord ; un refus est rendu tel quel. */
    private TokenResult issueTokens(TokenDecision decision, Instant now) {
        return switch (decision) {
            case TokenDecision.Refuse x -> x.result();
            case TokenDecision.FromCode g -> {
                IamStore.AuthCode c = g.code();
                UUID family = UUID.randomUUID();
                Tokens tokens = newTokens(g.account(), family, c.authTime(), c.amr(), now,
                        c.authTime().plus(settings.refreshMax()));
                store.recordCodeIssue(g.codeHash(), family, tokens.access().jti(), tokens.access().expiresAt());
                yield new TokenResult.Issued(tokens);
            }
            case TokenDecision.FromRefresh g -> {
                IamStore.RefreshToken t = g.token();
                yield new TokenResult.Issued(newTokens(g.account(), t.familyId(), t.authTime(), t.amr(), now,
                        t.familyExpiresAt()));
            }
        };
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
