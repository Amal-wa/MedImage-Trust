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

    /** Dernières entrées d'un type écrites par un acteur. */
    @Query("from AuditLog where type = :type and actor = :actor order by seq desc")
    List<AuditLogRow> latestOf(String type, String actor, Limit limit);

    @Query("from AuditLog where type = :type order by seq desc")
    List<AuditLogRow> latestOf(String type, Limit limit);

    /** Alertes de cette règle depuis {@code since} (millisecondes depuis 1970). */
    @Query("select count(this) from AuditLog where type = 'ALERT_RAISED' and resource = :rule and tsMs >= :since")
    long alertsSince(String rule, long since);

    /** Entrées de ce type pour cette ressource. */
    @Query("select count(this) from AuditLog where type = :type and resource = :resource")
    long countOf(String type, String resource);

    /** Dernière entrée de cette corrélation avant {@code before}, hors alertes : ce qui a déclenché une alerte. */
    @Query("from AuditLog where corr = :corr and seq < :before and type <> 'ALERT_RAISED' order by seq desc")
    List<AuditLogRow> trigger(String corr, long before, Limit limit);

    /**
     * Recherche dans la chaîne, de la plus récente à la plus ancienne. Un critère {@code null} ne filtre pas.
     *
     * @param before numéro exclu : seules les entrées plus anciennes
     * @param rule   règle d'alerte : ressource égale à la règle, ou {@code règle:détail}
     */
    default List<AuditLogRow> search(long before, String type, String rule, String corr, long fromMs, long toMs,
                                     int limit) {
        // Morceaux fixes ; toute valeur est un paramètre lié.
        var query = session().createSelectionQuery("from AuditLog where seq < :before and tsMs between :from and :to"
                        + (type == null ? "" : " and type = :type")
                        + (corr == null ? "" : " and corr = :corr")
                        + (rule == null ? "" : " and (resource = :rule or locate(:rulePrefix, resource) = 1)")
                        + " order by seq desc", AuditLogRow.class)
                .setParameter("before", before).setParameter("from", fromMs).setParameter("to", toMs)
                .setMaxResults(limit);
        if (type != null) {
            query.setParameter("type", type);
        }
        if (corr != null) {
            query.setParameter("corr", corr);
        }
        if (rule != null) {
            query.setParameter("rule", rule).setParameter("rulePrefix", rule + ":");
        }
        return query.getResultList();
    }

    /** Tenants qui peuvent avoir une chaîne, celui de la plateforme compris (tâche quotidienne de WildFly). */
    default List<UUID> chainTenants() {
        return session().createNativeQuery("SELECT t FROM audit_chain_tenants() AS t", UUID.class).getResultList();
    }

    /** Même liste, pour l'outil d'administration, qui lit la table {@code tenant}. */
    default List<UUID> allTenants() {
        return session().createNativeQuery("SELECT id FROM tenant ORDER BY id", UUID.class).getResultList();
    }

    @Insert
    void insert(AuditLogRow entry);
}
