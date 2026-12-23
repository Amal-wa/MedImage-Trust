package tn.medimagetrust.common.security.data;

import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.UUID;

/**
 * Dépôt Jakarta Data de {@link RevokedToken} ; implémentation générée par {@code hibernate-processor}.
 */
@Repository(dataStore = "revocation")
public interface RevokedTokenRepository {

    /** Méthode d'accès à la ressource (Jakarta Data 1.0, § 4.6). */
    StatelessSession session();

    /** Entrées du {@code jti} dans le tenant de la session (filtre {@code @TenantId} et Row-Level Security). */
    @Query("select count(this) from RevokedToken where jti = :jti")
    long countByJti(String jti);

    /**
     * Vrai si le compte existe dans ce tenant, n'est pas désactivé, et accepte une session authentifiée à {@code authTime}.
     * SQL natif : seules les quatre colonnes ouvertes à {@code revocation_reader}
     * ({@code iam/db/migration/V12__iam_sessions_password_reset.sql}) sont lues ; aucune entité ne donne plus.
     */
    default boolean sessionOpen(UUID tenant, UUID account, Instant authTime) {
        return !session().createNativeQuery("SELECT 1 FROM account WHERE tenant_id = :tenant AND id = :id "
                        + "AND NOT disabled AND (sessions_from IS NULL OR sessions_from <= :authTime)", Integer.class)
                .setParameter("tenant", tenant)
                .setParameter("id", account)
                .setParameter("authTime", authTime)
                .getResultList().isEmpty();
    }

    /**
     * {@code insert … on conflict do nothing} sur la clé {@code (tenant_id, jti)}, en SQL natif par la session du
     * dépôt : le tenant est écrit explicitement (celui de la session ; la Row-Level Security refuse tout autre tenant).
     *
     * @return vrai si la ligne a été insérée (premier usage)
     */
    default boolean insertIfAbsent(UUID tenant, String jti, Instant expiresAt) {
        return session().createNativeMutationQuery(
                        "INSERT INTO revoked_token (tenant_id, jti, expires_at) VALUES (:tenant, :jti, :exp) "
                                + "ON CONFLICT DO NOTHING")
                .setParameter("tenant", tenant)
                .setParameter("jti", jti)
                .setParameter("exp", expiresAt)
                .executeUpdate() == 1;
    }
}
