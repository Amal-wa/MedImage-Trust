package tn.medimagetrust.iam.audit.data;

import jakarta.data.Limit;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.List;

/**
 * Dépôt Jakarta Data du journal d'audit ({@link AuditLogEntry}) ; implémentation générée {@code AuditRepository_}.
 */
@Repository(dataStore = "iam")
public interface AuditRepository {

    /** Clé du verrou consultatif, la même que celle du déclencheur {@code audit_log_check_insert}. */
    String CHAIN_LOCK_KEY = "medimage.audit_log";

    /** Méthode d'accès à la ressource (Jakarta Data 1.0) : sert au verrou, que JDQL ne sait pas exprimer. */
    StatelessSession session();

    /**
     * Verrou consultatif de transaction {@code pg_advisory_xact_lock(hashtext(clé))}, libéré à la fin de la
     * transaction : sérialise les écrivains d'api et d'iam. Requête SQL native par la session du dépôt, clé liée en
     * paramètre ; jamais de connexion JDBC ouverte à la main.
     */
    default void lockChain() {
        session().createNativeQuery("SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext(:key))) AS verrou",
                        Integer.class)
                .setParameter("key", CHAIN_LOCK_KEY)
                .getSingleResult();
    }

    /** Tête de la chaîne : la dernière entrée (liste vide si le journal est vide). */
    @Query("from AuditLogEntry order by seq desc")
    List<AuditLogEntry> latest(Limit limit);

    @Insert
    void insert(AuditLogEntry entry);
}
