package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Journal d'audit chaîné du tenant de la session ({@link AuditLogRow}) : lecture et ajout seulement. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface AuditRepository {

    /** Clé du verrou d'une chaîne : la même que le déclencheur SQL et qu'iam. */
    String CHAIN_LOCK_KEY = "medimage.audit_log:";

    StatelessSession session();

    /** Verrou de la chaîne jusqu'à la fin de la transaction : sérialise les écrivains d'api, d'iam et de la base. */
    default void lockChain(UUID tenant) {
        session().createNativeQuery("SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext(:key))) AS verrou",
                        Integer.class)
                .setParameter("key", CHAIN_LOCK_KEY + tenant)
                .getSingleResult();
    }

    /** Genèse de la chaîne du tenant : zéros pour la chaîne historique, genèse du tenant sinon. */
    default byte[] genesis() {
        return session().createNativeQuery("SELECT audit_chain_genesis()", byte[].class).getSingleResult();
    }

    @Query("from AuditLog order by seq desc")
    List<AuditLogRow> latest(Limit limit);

    @Query("from AuditLog order by seq")
    List<AuditLogRow> oldest(Limit limit);

    @Find
    Optional<AuditLogRow> entry(long seq);

    @Query("from AuditLog where seq between :from and :to order by seq")
    List<AuditLogRow> range(long from, long to);

    @Insert
    void insert(AuditLogRow entry);
}
