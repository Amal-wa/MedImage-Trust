package tn.medimagetrust.iam.audit.data;

import tn.medimagetrust.common.audit.AlertPolicy;

import jakarta.data.Limit;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Dépôt Jakarta Data du journal d'audit ({@link AuditLogEntry}) ; implémentation générée {@code AuditRepository_}.
 */
@Repository(dataStore = "iam")
public interface AuditRepository {

    /**
     * Préfixe de la clé du verrou consultatif, suivi du tenant : la même clé que celle du déclencheur
     * {@code audit_log_check_insert} ({@code api/db/migration/V2__audit_log_multi_tenant.sql}), une chaîne par tenant.
     */
    String CHAIN_LOCK_KEY = "medimage.audit_log:";

    /** Méthode d'accès à la ressource (Jakarta Data 1.0) : sert au verrou, que JDQL ne sait pas exprimer. */
    StatelessSession session();

    /**
     * Verrou consultatif de transaction {@code pg_advisory_xact_lock(hashtext(clé))}, libéré à la fin de la
     * transaction : sérialise les écrivains d'api et d'iam. Requête SQL native par la session du dépôt, clé liée en
     * paramètre ; jamais de connexion JDBC ouverte à la main.
     */
    default void lockChain(UUID tenant) {
        session().createNativeQuery("SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext(:key))) AS verrou",
                        Integer.class)
                .setParameter("key", CHAIN_LOCK_KEY + tenant)
                .getSingleResult();
    }

    /** Tête de la chaîne du tenant de la session : la dernière entrée (liste vide si sa chaîne est vide). */
    @Query("from AuditLogEntry order by seq desc")
    List<AuditLogEntry> latest(Limit limit);

    /** Alerte A5 dans la chaîne du tenant de la session ; un même changement répété fait avancer son compteur. */
    default void raisePrivilegeAlert(String detail, String corr, Instant now) {
        session().createNativeQuery("SELECT 1 FROM (SELECT security_alert('A5', :detail, :detail, 1, "
                        + "make_interval(secs => :window), NULL, :corr, :now)) AS alerte", Integer.class)
                .setParameter("detail", detail).setParameter("window", (double) AlertPolicy.ALERT_WINDOW.toSeconds())
                .setParameter("corr", corr).setParameter("now", now).getSingleResult();
    }

    @Insert
    void insert(AuditLogEntry entry);
}
