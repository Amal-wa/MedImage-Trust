package tn.medimagetrust.iam;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceUnit;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.RepositoryTokenRevocationList;
import tn.medimagetrust.common.security.TokenRevocationList;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.keys.SigningKeyProvider;
import tn.medimagetrust.iam.mfa.MfaService;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.LoginService;
import tn.medimagetrust.iam.oauth.OAuthService;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.TokenIssuer;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.throttle.MemoryThrottle;

import java.security.SecureRandom;
import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Assemblage d'iam. En production (bean CDI) : réglages des propriétés système ({@link OAuthSettings}), unité de
 * persistance {@value #UNIT} (source JNDI {@code java:jboss/datasources/MedImageIamDS}, compte membre de
 * {@code iam_app} et de {@code app_role}, déclarée dans {@code META-INF/persistence.xml}), clés du magasin PKCS#12
 * ({@link KeyStoreSigningKeyProvider}), dépôts Jakarta Data (comptes, audit, liste de révocation de core). Les tests
 * sans serveur construisent le même assemblage avec des dépendances en mémoire ({@link #of}).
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

    /** Services prêts à l'emploi. */
    public record Services(OAuthService oauth, MfaService mfa, SigningKeyProvider keys, OAuthSettings settings) {
    }

    private volatile Services services;
    private final SigningKeyProvider keyProvider = new KeyStoreSigningKeyProvider();
    private final RepositoryAuditSink auditSink = new RepositoryAuditSink(this::unit);
    private final TokenRevocationList revocations = new RepositoryTokenRevocationList(this::unit);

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
        Supplier<Optional<AuditSink>> audit = () -> Optional.of(auditSink);
        Clock clock = Clock.systemUTC();
        SecureRandom random = new SecureRandom();
        IamStore store = new RepositoryIamStore(this::unit);
        PasswordHasher hasher = PasswordHasher.specification();
        TotpSecretCipher cipher = new TotpSecretCipher(keyProvider::totpKey, random);
        LoginService login = new LoginService(store, hasher, cipher, new MemoryThrottle(), new MemoryThrottle(),
                audit, clock);
        TokenIssuer issuer = new TokenIssuer(settings.get(), keyProvider, audit, clock, random);
        OAuthService oauth = new OAuthService(settings.get(), store, login, issuer, keyProvider, revocations, audit,
                clock, random);
        MfaService mfa = new MfaService(store, cipher, hasher, audit, clock, random, settings.get().totpIssuer());
        return Optional.of(new Services(oauth, mfa, keyProvider, settings.get()));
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
