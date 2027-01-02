package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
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

    /** Dates des entrées d'un type depuis {@code since} (millisecondes depuis 1970). */
    @Query("select tsMs from AuditLog where type = :type and tsMs > :since")
    List<Long> timesOf(String type, long since);

    /** Alertes de cette règle depuis {@code since} (millisecondes depuis 1970). */
    @Query("select count(this) from AuditLog where type = 'ALERT_RAISED' and resource = :rule and tsMs >= :since")
    long alertsSince(String rule, long since);

    /** Compteur d'une alerte : nombre de fois où le cas s'est présenté dans sa fenêtre, et la dernière. */
    record Repeats(int occurrences, Instant last) {
    }

    /** Compteurs de ces alertes, par numéro d'entrée ({@code security_alert}, V16). */
    default Map<Long, Repeats> repeats(UUID tenant, List<Long> entries) {
        Map<Long, Repeats> out = new HashMap<>();
        if (!entries.isEmpty()) {
            for (Object[] row : session().createNativeQuery("SELECT seq, occurrences, last_at FROM security_alert "
                            + "WHERE tenant_id = :tenant AND seq IN (:entries)", Object[].class)
                    .addScalar("seq", Long.class).addScalar("occurrences", Integer.class).addScalar("last_at", Instant.class)
                    .setParameter("tenant", tenant).setParameterList("entries", entries).getResultList()) {
                out.put((Long) row[0], new Repeats((Integer) row[1], (Instant) row[2]));
            }
        }
        return out;
    }

    /**
     * Règle à seuil, comptée dans la chaîne : événements de ces types écrits par {@code actor}. Sous le verrou de la chaîne :
     * deux événements simultanés, sur une instance ou sur deux, lèvent une seule alerte et son compteur reste exact. Il couvre la
     * fenêtre qui précède l'alerte et tout ce qui la suit pendant une fenêtre.
     *
     * @return nombre d'événements si l'alerte vient d'être inscrite, vide sinon
     */
    default OptionalInt activityAlert(UUID tenant, String rule, List<String> types, String actor, int threshold,
                                      Duration window, String corr, Instant now) {
        lockChain(tenant);
        Object[] open = session().createNativeQuery("SELECT raised_at, occurrences FROM security_alert WHERE tenant_id = :tenant "
                        + "AND rule = :rule AND case_hash = sha256(convert_to(:actor, 'UTF8')) AND raised_at > :since "
                        + "ORDER BY raised_at DESC LIMIT 1", Object[].class)
                .addScalar("raised_at", Instant.class).addScalar("occurrences", Integer.class)
                .setParameter("tenant", tenant).setParameter("rule", rule).setParameter("actor", actor)
                .setParameter("since", now.minus(window)).getResultStream().findFirst().orElse(null);
        Instant since = (open == null ? now : (Instant) open[0]).minus(window);
        int total = Math.toIntExact(session().createSelectionQuery("select count(a) from AuditLog a where a.type in :types "
                        + "and a.actor = :actor and a.tsMs > :since", Long.class)
                .setParameterList("types", types).setParameter("actor", actor).setParameter("since", since.toEpochMilli())
                .getSingleResult());
        if (open == null ? total < threshold : total <= (Integer) open[1]) {
            return OptionalInt.empty();
        }
        // Jamais regroupée avec d'autres comptes. Précision : l'acteur ; une ressource du journal a 64 caractères au plus.
        session().createNativeQuery("SELECT 1 FROM (SELECT security_alert(:rule, :actor, :detail, :total, "
                        + "make_interval(secs => :window), CAST(NULL AS integer), :corr, :now)) AS alerte", Integer.class)
                .setParameter("rule", rule).setParameter("actor", actor)
                .setParameter("detail", actor.substring(0, Math.min(actor.length(), 60))).setParameter("total", total)
                .setParameter("window", (double) window.toSeconds()).setParameter("corr", corr).setParameter("now", now)
                .getSingleResult();
        return open == null ? OptionalInt.of(total) : OptionalInt.empty();
    }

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
