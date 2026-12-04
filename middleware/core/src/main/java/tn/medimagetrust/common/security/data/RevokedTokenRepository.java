package tn.medimagetrust.common.security.data;

import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;

/**
 * Dépôt Jakarta Data de {@link RevokedToken} ; implémentation générée par {@code hibernate-processor}.
 */
@Repository(dataStore = "revocation")
public interface RevokedTokenRepository {

    /** Méthode d'accès à la ressource (Jakarta Data 1.0, § 4.6). */
    StatelessSession session();

    @Query("select count(this) from RevokedToken where jti = :jti")
    long countByJti(String jti);

    /**
     * Inscription idempotente : {@code insert … on conflict do nothing} (HQL d'Hibernate, absent de JDQL), par la
     * session du dépôt, avec paramètres liés. Vrai si une ligne a été ajoutée.
     */
    default boolean insertIfAbsent(String jti, Instant expiresAt) {
        return session().createMutationQuery(
                        "insert into RevokedToken (jti, expiresAt) values (:jti, :exp) on conflict do nothing")
                .setParameter("jti", jti)
                .setParameter("exp", expiresAt)
                .executeUpdate() == 1;
    }
}
