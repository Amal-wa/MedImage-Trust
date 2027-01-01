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
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.PasetoGrantTokens;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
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
 * iam complet sans serveur : mêmes services que la production ({@link IamComponents#assemble}), avec magasin,
 * compteurs de ralentissement, révocation, audit et clés en mémoire. Mots de passe, secrets TOTP et clés sont tirés à
 * l'exécution par {@link SecureRandom} : rien n'est écrit dans le dépôt.
 *
 * <p>{@link #sibling()} construit une <b>seconde instance indépendante</b> d'iam (nouveaux objets de service) sur les
 * mêmes données partagées (comptes, compteurs, liste de révocation, clés, horloge) : comme deux serveurs derrière un
 * répartiteur, sur la même base et le même magasin de clés.</p>
 */
public final class IamFixture {

    /** Hôtes distincts : iam sur {@code iam.medimage.test}, api sur {@code api.medimage.test}, PWA sur {@code www.}. */
    public static final String ISSUER = "https://iam.medimage.test";
    public static final String COOKIE_DOMAIN = "medimage.test";
    public static final String CLIENT_ID = "pwa";
    public static final String REDIRECT = "https://www.medimage.test/connexion/retour";
    public static final String ORIGIN = "https://www.medimage.test";
    public static final String API_AUDIENCE = "medimage-api";

    /** Compte de test : mot de passe et secret TOTP tirés au hasard ; {@code tenant} : son établissement. */
    public record TestAccount(UUID id, String login, char[] password, byte[] totpSecret, List<String> recoveryCodes,
                              UUID tenant) {
        /** Mot de passe tel que le formulaire l'envoie (en clair, sous TLS en production). */
        public String passwordText() {
            return new String(password);
        }
    }

    /**
     * Tenant (établissement) des comptes créés par {@link #createAccount(String, List)}, tiré au hasard et créé actif
     * dans le magasin ; partagé par {@link #sibling()}.
     */
    public final UUID tenant;
    public final TestSupport.MutableClock clock;
    public final TestSupport.RecordingAuditSink audit;
    public final TestSupport.InMemoryRevocationList revocations;
    public final InMemoryIamStore store;
    public final InMemoryThrottleStore throttle;
    public final TestSigningKeyProvider keys;
    public final SecureRandom random = new SecureRandom();
    public final PasswordHasher hasher;
    public final OAuthSettings settings;
    public final TotpSecretCipher cipher;
    public final IamComponents components;
    private final Supplier<Optional<AuditSink>> auditSupplier;

    public IamFixture() {
        this(PasswordHasher.Params.SPECIFICATION);
    }

    public IamFixture(PasswordHasher.Params params) {
        this(params, null);
    }

    /**
     * Instance d'iam ; {@code shared} non nul : seconde instance sur les données de {@code shared} (comptes, compteurs,
     * liste de révocation, clés, audit, horloge), avec des objets de service construits à neuf.
     */
    private IamFixture(PasswordHasher.Params params, IamFixture shared) {
        this.clock = shared != null ? shared.clock
                : new TestSupport.MutableClock(Instant.parse("2026-12-01T10:00:00Z"));
        this.audit = shared != null ? shared.audit : new TestSupport.RecordingAuditSink();
        this.revocations = shared != null ? shared.revocations : new TestSupport.InMemoryRevocationList();
        this.store = shared != null ? shared.store : new InMemoryIamStore();
        this.revocations.accounts = store;
        this.tenant = shared != null ? shared.tenant : newTenant(store, "hopital-h1");
        this.throttle = shared != null ? shared.throttle : new InMemoryThrottleStore();
        this.keys = shared != null ? shared.keys : new TestSigningKeyProvider(Instant.parse("2026-11-01T00:00:00Z"));
        this.auditSupplier = () -> Optional.of(audit);
        this.hasher = new PasswordHasher(params, random);
        this.settings = settings();
        this.cipher = new TotpSecretCipher(keys::totpKey, random);
        this.components = IamComponents.of(IamComponents.assemble(new IamComponents.Dependencies(settings, store,
                throttle, keys, new CountingGrantTokens(new PasetoGrantTokens(keys, CLIENT_ID, clock, random), store),
                revocations, revocations, hasher, auditSupplier, clock, random)));
    }

    /**
     * Seconde instance indépendante d'iam : services, émetteur, chiffrement des codes et des jetons construits à neuf,
     * sur les comptes, compteurs, liste de révocation, clés, audit et horloge de celle-ci.
     */
    public IamFixture sibling() {
        return new IamFixture(hasher.params(), this);
    }

    private static OAuthSettings settings() {
        Map<String, String> props = Map.of(
                OAuthSettings.ISSUER, ISSUER,
                OAuthSettings.COOKIE_DOMAIN, COOKIE_DOMAIN,
                OAuthSettings.CLIENT_ID, CLIENT_ID,
                OAuthSettings.REDIRECT_URIS, REDIRECT + ",https://www.medimage.test/autre",
                OAuthSettings.ALLOWED_ORIGINS, ORIGIN,
                OAuthSettings.API_AUDIENCE_PROPERTY, API_AUDIENCE);
        return OAuthSettings.load(props::get).orElseThrow();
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

    /** Nouveau tenant actif, d'identifiant aléatoire, comme {@code create-account.sh --create-tenant <nom>}. */
    public static UUID newTenant(InMemoryIamStore store, String name) {
        UUID id = UUID.randomUUID();
        store.createTenant(id, name);
        return id;
    }

    /** Nouveau tenant actif de cette instance (données partagées avec {@link #sibling()}). */
    public UUID newTenant(String name) {
        return newTenant(store, name);
    }

    /** Compte créé comme par l'outil d'administration, dans {@link #tenant} : TOTP non confirmé, 10 codes de secours. */
    public TestAccount createAccount(String login, List<String> roles) {
        return createAccount(tenant, login, roles);
    }

    /** Compte créé comme par l'outil d'administration dans le tenant donné. */
    public TestAccount createAccount(UUID tenantId, String login, List<String> roles) {
        UUID id = UUID.randomUUID();
        char[] password = randomPassword();
        byte[] secret = Totp.newSecret(random);
        store.createAccount(new Account(tenantId, id, login, hasher.hash(PasswordPolicy.hashInput(java.nio.CharBuffer.wrap(password))),
                cipher.seal(id, secret), false, null, 0, roles, "H1", ThrottlePolicy.State.CLEAR));
        List<String> codes = RecoveryCodes.generate(random);
        List<String> phcs = new ArrayList<>();
        for (String c : codes) {
            phcs.add(hasher.hash(RecoveryCodes.hashInput(c)));
        }
        store.createRecoveryCodes(tenantId, id, phcs);
        return new TestAccount(id, login, password, secret, codes, tenantId);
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
        /** Paramètres de chemin de la ressource visée (par exemple {@code etab}). */
        public final MultivaluedMap<String, String> pathParameters = new jakarta.ws.rs.core.MultivaluedHashMap<>();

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
                        case "getUriInfo" -> uriInfo();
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

        private jakarta.ws.rs.core.UriInfo uriInfo() {
            return (jakarta.ws.rs.core.UriInfo) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {jakarta.ws.rs.core.UriInfo.class}, (p, m, a) -> switch (m.getName()) {
                        case "getPathParameters" -> pathParameters;
                        case "toString" -> "ApiUriInfo";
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
