package tn.medimagetrust.common.security;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceUnit;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.data.RevokedTokenRepository_;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Liste de révocation PostgreSQL (table {@code revoked_token} de {@code iam/db/migration/V3__iam.sql}), par le dépôt Jakarta
 * Data {@link tn.medimagetrust.common.security.data.RevokedTokenRepository}.
 *
 * <p>Bean CDI (api, et filtres d'iam) : unité de persistance {@value #UNIT} (source JNDI
 * {@code java:jboss/datasources/MedImageDS}, compte membre de {@code revocation_reader}, lecture seule), déclarée dans
 * le {@code persistence.xml} de chaque WAR. iam écrit par sa propre instance ({@link #RepositoryTokenRevocationList(
 * Supplier)}) sur son unité {@code iam} (source {@code MedImageIamDS}, rôle {@code iam_app}, qui écrit). Aucune
 * connexion au déploiement : une base absente ne bloque pas le déploiement, elle fait refuser les jetons.</p>
 *
 * <p><b>Tenant.</b> Chaque opération ouvre sa transaction dans le tenant donné ({@link DataSessions}) : filtre
 * Hibernate {@code @TenantId} et Row-Level Security PostgreSQL ({@code medimage.tenant_id}). La clé primaire de
 * {@code revoked_token} est {@code (tenant_id, jti)}.</p>
 *
 * <p><b>Échec fermé.</b> Unité absente, base injoignable, erreur SQL, tenant absent ou {@code jti} mal formé :
 * {@link #isRevoked} et {@link #isSessionClosed}
 * répondent <b>vrai</b> (jeton refusé) ; {@link #revoke} lève une exception (la déconnexion est refusée, jamais annoncée
 * réussie à tort).</p>
 */
@ApplicationScoped
public class RepositoryTokenRevocationList implements TokenRevocationList, UsedTokenList {

    /** Unité de persistance en lecture seule (rôle {@code revocation_reader}), présente dans api et dans iam. */
    public static final String UNIT = "revocation";

    /** {@code jti} accepté : base64url, 16 à 64 caractères (iam émet 22 caractères, 128 bits). */
    private static final Pattern JTI = Pattern.compile("[A-Za-z0-9_-]{16,64}");

    @PersistenceUnit(unitName = UNIT)
    EntityManagerFactory injected;

    private final Supplier<EntityManagerFactory> factory;

    /** Bean CDI : unité {@value #UNIT} injectée par le serveur. */
    public RepositoryTokenRevocationList() {
        this.factory = null;
    }

    /** Fabrique donnée (iam : son unité d'écriture ; tests d'intégration). */
    public RepositoryTokenRevocationList(Supplier<EntityManagerFactory> factory) {
        this.factory = Objects.requireNonNull(factory, "factory");
    }

    @Override
    public boolean isRevoked(UUID tenant, String jti) {
        if (tenant == null || jti == null || !JTI.matcher(jti).matches()) {
            return true;
        }
        try {
            return sessions().inTransaction(tenant, s -> new RevokedTokenRepository_(s).countByJti(jti) > 0);
        } catch (RuntimeException e) {
            SafeLog.error("Liste de révocation illisible : jeton refusé (échec fermé)");
            return true;
        }
    }

    @Override
    public boolean isSessionClosed(UUID tenant, String subject, Instant authTime, Integer rolesVersion) {
        if (tenant == null || subject == null || authTime == null || rolesVersion == null) {
            return true;
        }
        try {
            UUID account = UUID.fromString(subject);
            return sessions().inTransaction(tenant,
                    s -> !new RevokedTokenRepository_(s).sessionOpen(tenant, account, authTime, rolesVersion));
        } catch (RuntimeException e) {
            SafeLog.error("État du compte illisible : jeton refusé (échec fermé)");
            return true;
        }
    }

    @Override
    public void revoke(UUID tenant, String jti, Instant exp) {
        if (tenant == null || jti == null || !JTI.matcher(jti).matches() || exp == null) {
            throw new IllegalArgumentException("Révocation invalide");
        }
        try {
            sessions().inTransaction(tenant, s -> new RevokedTokenRepository_(s).insertIfAbsent(tenant, jti, exp));
        } catch (RuntimeException e) {
            SafeLog.error("Révocation impossible : opération refusée");
            throw new IllegalStateException("Révocation impossible");
        }
    }

    /**
     * Premier usage d'un jeton sans état d'iam : {@code insert … on conflict do nothing} sur la clé primaire de
     * {@code revoked_token} ; la seconde de deux transactions simultanées attend la première, puis n'insère rien.
     */
    @Override
    public boolean markUsed(UUID tenant, String jti, Instant exp) {
        if (tenant == null || jti == null || !JTI.matcher(jti).matches() || exp == null) {
            throw new IllegalArgumentException("Inscription invalide");
        }
        try {
            return sessions().inTransaction(tenant,
                    s -> new RevokedTokenRepository_(s).insertIfAbsent(tenant, jti, exp));
        } catch (RuntimeException e) {
            SafeLog.error("Liste des jetons utilisés injoignable : opération refusée");
            throw new IllegalStateException("Liste des jetons utilisés injoignable");
        }
    }

    private DataSessions sessions() {
        return new DataSessions(factory != null ? factory : () -> injected);
    }
}
