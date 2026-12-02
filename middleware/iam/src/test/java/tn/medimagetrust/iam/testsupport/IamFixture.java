package tn.medimagetrust.iam.testsupport;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.AbstractMultivaluedMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.AuthenticationFilter;
import tn.medimagetrust.common.security.SecurityConfiguration;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.mfa.MfaService;
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.LoginService;
import tn.medimagetrust.iam.oauth.OAuthService;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.TokenIssuer;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.throttle.MemoryThrottle;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.lang.reflect.Proxy;
import java.security.Principal;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * iam complet sans serveur : mêmes services que la production, avec magasin, révocation, audit et clés en mémoire.
 * Mots de passe, secrets TOTP et clés sont tirés à l'exécution par {@link SecureRandom} : rien n'est écrit dans le
 * dépôt.
 */
public final class IamFixture {

    /** Hôtes distincts : iam sur {@code iam.medimage.test}, api sur {@code api.medimage.test}, PWA sur {@code www.}. */
    public static final String ISSUER = "https://iam.medimage.test";
    public static final String COOKIE_DOMAIN = "medimage.test";
    public static final String CLIENT_ID = "pwa";
    public static final String REDIRECT = "https://www.medimage.test/connexion/retour";
    public static final String ORIGIN = "https://www.medimage.test";
    public static final String API_AUDIENCE = "medimage-api";

    /** Compte de test : mot de passe et secret TOTP tirés au hasard. */
    public record TestAccount(UUID id, String login, char[] password, byte[] totpSecret, List<String> recoveryCodes) {
        /** Mot de passe tel que le formulaire l'envoie (en clair, sous TLS en production). */
        public String passwordText() {
            return new String(password);
        }
    }

    public final TestSupport.MutableClock clock = new TestSupport.MutableClock(Instant.parse("2026-12-01T10:00:00Z"));
    public final TestSupport.RecordingAuditSink audit = new TestSupport.RecordingAuditSink();
    public final TestSupport.InMemoryRevocationList revocations = new TestSupport.InMemoryRevocationList();
    public final InMemoryIamStore store = new InMemoryIamStore();
    public final TestSigningKeyProvider keys = new TestSigningKeyProvider(Instant.parse("2026-11-01T00:00:00Z"));
    public final SecureRandom random = new SecureRandom();
    public final PasswordHasher hasher;
    public final OAuthSettings settings;
    public final TotpSecretCipher cipher;
    public final IamComponents components;
    private final Supplier<Optional<AuditSink>> auditSupplier = () -> Optional.of(audit);

    public IamFixture() {
        this(PasswordHasher.Params.SPECIFICATION);
    }

    public IamFixture(PasswordHasher.Params params) {
        this.hasher = new PasswordHasher(params, random);
        Map<String, String> props = Map.of(
                OAuthSettings.ISSUER, ISSUER,
                OAuthSettings.COOKIE_DOMAIN, COOKIE_DOMAIN,
                OAuthSettings.CLIENT_ID, CLIENT_ID,
                OAuthSettings.REDIRECT_URIS, REDIRECT + ",https://www.medimage.test/autre",
                OAuthSettings.ALLOWED_ORIGINS, ORIGIN,
                OAuthSettings.API_AUDIENCE_PROPERTY, API_AUDIENCE);
        this.settings = OAuthSettings.load(props::get).orElseThrow();
        this.cipher = new TotpSecretCipher(keys::totpKey, random);
        LoginService login = new LoginService(store, hasher, cipher, new MemoryThrottle(), new MemoryThrottle(),
                auditSupplier, clock);
        TokenIssuer issuer = new TokenIssuer(settings, keys, auditSupplier, clock, random);
        OAuthService oauth = new OAuthService(settings, store, login, issuer, keys, revocations, auditSupplier,
                clock, random);
        MfaService mfa = new MfaService(store, cipher, hasher, auditSupplier, clock, random, "MedImage-Trust");
        this.components = IamComponents.of(new IamComponents.Services(oauth, mfa, keys, settings));
    }

    /** Mot de passe aléatoire de 24 caractères (jamais une valeur fixe). */
    public char[] randomPassword() {
        byte[] b = new byte[18];
        random.nextBytes(b);
        return Base64Url.encode(b).toCharArray();
    }

    /** Mauvais mot de passe de bonne longueur (24 caractères aléatoires) : vérifié par Argon2id. */
    public String randomPasswordText() {
        return new String(randomPassword());
    }

    /** Compte créé comme par l'outil d'administration : TOTP non confirmé, 10 codes de secours. */
    public TestAccount createAccount(String login, List<String> roles) {
        UUID id = UUID.randomUUID();
        char[] password = randomPassword();
        byte[] secret = Totp.newSecret(random);
        store.createAccount(new Account(id, login, hasher.hash(PasswordPolicy.hashInput(java.nio.CharBuffer.wrap(password))),
                cipher.seal(id, secret), false, null, 0, roles, "H1", ThrottlePolicy.State.CLEAR));
        List<String> codes = RecoveryCodes.generate(random);
        List<String> phcs = new ArrayList<>();
        for (String c : codes) {
            phcs.add(hasher.hash(RecoveryCodes.hashInput(c)));
        }
        store.replaceRecoveryCodes(id, phcs, clock.instant());
        return new TestAccount(id, login, password, secret, codes);
    }

    /** Code TOTP du pas courant. */
    public String totpNow(TestAccount a) {
        return Totp.code(a.totpSecret(), Totp.step(clock.instant()));
    }

    /** Filtre d'authentification de core configuré comme dans api (audience {@code medimage-api}). */
    public AuthenticationFilter apiFilter() {
        SecurityConfiguration config = SecurityConfiguration.of(ISSUER, API_AUDIENCE,
                pid -> keys.find(pid, clock.instant()));
        return new AuthenticationFilter(config, () -> Optional.of(revocations), auditSupplier, clock);
    }

    /** Requête vers api simulée, pour le filtre de core. */
    public static final class ApiRequest {
        public final MultivaluedMap<String, String> headers =
                new AbstractMultivaluedMap<>(new TreeMap<>(String.CASE_INSENSITIVE_ORDER)) { };
        public SecurityContext securityContext = new SecurityContext() {
            @Override
            public Principal getUserPrincipal() {
                return null;
            }

            @Override
            public boolean isUserInRole(String role) {
                return false;
            }

            @Override
            public boolean isSecure() {
                return true;
            }

            @Override
            public String getAuthenticationScheme() {
                return null;
            }
        };
        public Response aborted;

        public ApiRequest(String accessToken, String fingerprintCookie) {
            if (accessToken != null) {
                headers.add("Authorization", "Bearer " + accessToken);
            }
            if (fingerprintCookie != null) {
                headers.add("Cookie", "__Secure-Fgp=" + fingerprintCookie);
            }
        }

        public ContainerRequestContext context() {
            return (ContainerRequestContext) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {ContainerRequestContext.class}, (p, m, a) -> switch (m.getName()) {
                        case "getHeaders" -> headers;
                        case "getCookies" -> Map.of();
                        case "getSecurityContext" -> securityContext;
                        case "setSecurityContext" -> {
                            securityContext = (SecurityContext) a[0];
                            yield null;
                        }
                        case "abortWith" -> {
                            aborted = (Response) a[0];
                            yield null;
                        }
                        case "toString" -> "ApiRequest";
                        case "hashCode" -> System.identityHashCode(p);
                        case "equals" -> p == a[0];
                        default -> throw new UnsupportedOperationException(m.getName());
                    });
        }

        /** Statut d'un {@code GET /whoami} simulé : 200 si le filtre a installé un principal, sinon le refus. */
        public int whoamiStatus() {
            if (aborted != null) {
                return aborted.getStatus();
            }
            return securityContext.getUserPrincipal() != null ? 200 : 401;
        }
    }
}
