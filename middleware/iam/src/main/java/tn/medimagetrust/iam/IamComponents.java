package tn.medimagetrust.iam;

import jakarta.annotation.Resource;
import jakarta.enterprise.concurrent.ManagedExecutorService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceUnit;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.security.RepositoryTokenRevocationList;
import tn.medimagetrust.common.security.TokenRevocationList;
import tn.medimagetrust.common.security.UsedTokenList;
import tn.medimagetrust.common.watch.ServerErrors;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.account.AccountService;
import tn.medimagetrust.iam.account.ActivationService;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.keys.SigningKeyProvider;
import tn.medimagetrust.iam.mfa.MfaService;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.GrantTokens;
import tn.medimagetrust.iam.oauth.LoginService;
import tn.medimagetrust.iam.oauth.OAuthService;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.PasetoGrantTokens;
import tn.medimagetrust.iam.oauth.TokenIssuer;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Assemblage d'iam. En production (bean CDI) : réglages des propriétés système ({@link OAuthSettings}), unité de
 * persistance {@value #UNIT} (source JNDI {@code java:jboss/datasources/MedImageIamDS}, compte membre de
 * {@code iam_app} et de {@code app_role}, déclarée dans {@code META-INF/persistence.xml}), clés du magasin PKCS#12
 * ({@link KeyStoreSigningKeyProvider}), dépôts Jakarta Data (comptes, compteurs de ralentissement, audit, liste de
 * révocation de core). Les tests construisent le même assemblage ({@link #assemble}) avec d'autres dépendances : en
 * mémoire, ou sur PostgreSQL pour le test d'interchangeabilité de deux instances.
 *
 * <p><b>Sans état.</b> Les objets construits ici ne gardent aucune donnée de session ni de connexion : codes et jetons
 * de rafraîchissement sont des jetons chiffrés ({@link PasetoGrantTokens}), l'usage unique et les familles révoquées
 * sont dans {@code revoked_token}, les compteurs dans {@code login_throttle} et dans la ligne du compte. Le cache
 * {@link #services} n'est qu'un assemblage de configuration, reconstructible à l'identique sur toute instance.</p>
 *
 * <p>Tout est construit à la première requête, jamais au déploiement : un réglage absent rend chaque opération OAuth
 * indisponible (503), sans empêcher le déploiement ni la sonde {@code https://iam.<domaine>/health}. L'unité de
 * persistance ne se connecte pas au déploiement ({@code hibernate.boot.allow_jdbc_metadata_access=false}) : une base
 * absente fait échouer la première requête (refus), pas le déploiement.</p>
 */
@ApplicationScoped
public class IamComponents {

    /** Unité de persistance d'écriture d'iam (source {@code MedImageIamDS}). */
    public static final String UNIT = "iam";

    @PersistenceUnit(unitName = UNIT)
    EntityManagerFactory iamUnit;
    /** Exécuteur du serveur, pour le seul décompte des erreurs. */
    @Resource
    ManagedExecutorService background;

    /** Services prêts à l'emploi. */
    public record Services(OAuthService oauth, MfaService mfa, AccountService accounts, ActivationService activation,
                           SigningKeyProvider keys, OAuthSettings settings) {
    }

    private volatile Services services;
    private final KeyStoreSigningKeyProvider keyProvider = new KeyStoreSigningKeyProvider();
    private final RepositoryAuditSink auditSink = new RepositoryAuditSink(this::unit);
    private final RepositoryTokenRevocationList revocations = new RepositoryTokenRevocationList(this::unit);
    private final RepositoryIamStore store = new RepositoryIamStore(this::unit);
    private final UsageLimits limits = new UsageLimits(new DataSessions(this::unit), Clock.systemUTC());
    private final ServerErrors serverErrors = new ServerErrors(new DataSessions(this::unit), "iam", Clock.systemUTC(),
            task -> background.execute(task));

    /** Bean CDI. */
    public IamComponents() {
    }

    /** Assemblage explicite (tests sans serveur). */
    public static IamComponents of(Services services) {
        IamComponents c = new IamComponents();
        c.services = Objects.requireNonNull(services, "services");
        return c;
    }

    /** Destination d'audit d'iam : la table {@code audit_log} (produite pour les filtres de core par {@link IamProducers}). */
    public AuditSink auditSink() {
        return auditSink;
    }

    /**
     * Écriture dans la liste de révocation unique ({@code revoked_token}) : même classe que le bean de core, sur
     * l'unité {@code iam} (rôle {@code iam_app}, droit INSERT). La lecture par les filtres passe par le bean de core.
     */
    public TokenRevocationList revocations() {
        return revocations;
    }

    /** Services, ou vide si la configuration est incomplète (l'appelant répond 503). */
    public Optional<Services> services() {
        Services s = services;
        if (s != null) {
            return Optional.of(s);
        }
        synchronized (this) {
            if (services == null) {
                services = build().orElse(null);
            }
            return Optional.ofNullable(services);
        }
    }

    private Optional<Services> build() {
        Optional<OAuthSettings> settings = OAuthSettings.load(System::getProperty);
        if (settings.isEmpty()) {
            return Optional.empty();
        }
        Clock clock = Clock.systemUTC();
        SecureRandom random = new SecureRandom();
        KeyStoreSigningKeyProvider keys = keyProvider;
        RepositoryThrottleStore throttle = new RepositoryThrottleStore(this::unit, keys::throttleKey);
        return Optional.of(assemble(new Dependencies(settings.get(), store, throttle,
                keys, new PasetoGrantTokens(keys, settings.get().clientId(), clock, random), revocations, revocations,
                PasswordHasher.specification(), () -> Optional.of(auditSink), clock, random)));
    }

    /**
     * Dépendances d'une instance d'iam.
     *
     * @param settings    réglages OAuth
     * @param store       comptes
     * @param throttle    compteurs de ralentissement par adresse et par identifiant inconnu
     * @param keys        clés de signature et clé AES du secret TOTP
     * @param grants      codes d'autorisation et jetons de rafraîchissement (jetons chiffrés)
     * @param revocations lecture et écriture de la liste de révocation
     * @param used        inscription des {@code jti} consommés (usage unique, même liste)
     * @param hasher      hachage des mots de passe
     * @param audit       destination d'audit
     * @param clock       horloge
     * @param random      aléa
     */
    public record Dependencies(OAuthSettings settings, IamStore store, ThrottleStore throttle, SigningKeyProvider keys,
                               GrantTokens grants, TokenRevocationList revocations, UsedTokenList used,
                               PasswordHasher hasher, Supplier<Optional<AuditSink>> audit, Clock clock,
                               SecureRandom random) {
        public Dependencies {
            Objects.requireNonNull(settings, "settings");
            Objects.requireNonNull(store, "store");
            Objects.requireNonNull(throttle, "throttle");
            Objects.requireNonNull(keys, "keys");
            Objects.requireNonNull(grants, "grants");
            Objects.requireNonNull(revocations, "revocations");
            Objects.requireNonNull(used, "used");
            Objects.requireNonNull(hasher, "hasher");
            Objects.requireNonNull(audit, "audit");
            Objects.requireNonNull(clock, "clock");
            Objects.requireNonNull(random, "random");
        }
    }

    /** Assemblage des services : le même en production et dans les tests. */
    public static Services assemble(Dependencies d) {
        TotpSecretCipher cipher = new TotpSecretCipher(d.keys()::totpKey, d.random());
        LoginService login = new LoginService(d.store(), d.hasher(), cipher, d.throttle(), d.audit(), d.clock());
        TokenIssuer issuer = new TokenIssuer(d.settings(), d.keys(), d.clock(), d.random());
        OAuthService oauth = new OAuthService(d.settings(), d.store(), login, issuer, d.grants(), d.keys(),
                d.revocations(), d.used(), d.audit(), d.clock());
        MfaService mfa = new MfaService(d.store(), cipher, d.hasher(), d.throttle(), d.audit(), d.clock(), d.random(),
                d.settings().totpIssuer());
        AccountService accounts = new AccountService(d.store(), d.hasher(), d.throttle(), d.audit(), d.clock(),
                d.random());
        ActivationService activation = new ActivationService(d.store(), d.hasher(), cipher, d.grants(), d.throttle(), d.audit(),
                d.clock(), d.random(), d.settings().totpIssuer());
        return new Services(oauth, mfa, accounts, activation, d.keys(), d.settings());
    }

    /**
     * Purge des entrées expirées de la liste de révocation et des compteurs de ralentissement inactifs (minuterie
     * {@link ExpiredEntriesPurge}).
     *
     * @return nombre d'entrées supprimées
     */
    public long purgeExpired() {
        return store.purgeExpired();
    }

    /** Refus non écrits au journal résumés, compteurs d'alerte inactifs retirés ; même minuterie. */
    public long sweepWatch() {
        return store.sweepWatch(Clock.systemUTC().instant());
    }

    /** Réponses 5xx d'iam, comptées en base (SEC-R04) ; minuterie {@link ServerErrorWatch}. */
    public ServerErrors serverErrors() {
        return serverErrors;
    }

    /** Limites par compte, dans l'unité d'iam. */
    public UsageLimits limits() {
        return limits;
    }

    /** Unité de persistance injectée ; absente (hors serveur) : exception, donc opération refusée. */
    private EntityManagerFactory unit() {
        EntityManagerFactory emf = iamUnit;
        if (emf == null) {
            throw new IllegalStateException("Unité de persistance d'iam absente");
        }
        return emf;
    }
}
