package tn.medimagetrust.iam.data;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.jpa.HibernatePersistenceConfiguration;
import tn.medimagetrust.common.data.LocalPersistence;
import tn.medimagetrust.common.security.data.RevokedToken;
import tn.medimagetrust.iam.audit.data.AuditLogEntry;
import tn.medimagetrust.iam.store.data.AccountActivationEntity;
import tn.medimagetrust.iam.store.data.AccountEntity;
import tn.medimagetrust.iam.store.data.LoginThrottleEntity;
import tn.medimagetrust.iam.store.data.RecoveryCodeEntity;
import tn.medimagetrust.iam.store.data.TenantEntity;

import java.util.List;
import java.util.Map;

/**
 * Définition de l'unité de persistance {@code iam} hors serveur (outil CLI de création de compte, tests) : mêmes
 * entités et mêmes réglages que {@code META-INF/persistence.xml}, ce que vérifie {@code PersistenceXmlTest}.
 *
 * <p>Dans WildFly, l'unité vient du {@code persistence.xml} (JTA, source JNDI) ; hors serveur, la connexion est
 * décrite ici (transactions locales, pool interne d'Hibernate d'une connexion). Le schéma n'est jamais créé ni
 * modifié par Hibernate : il est géré par les fichiers SQL versionnés ({@code db/0xx_*.sql}).</p>
 */
public final class IamPersistence {

    /** Nom de l'unité d'écriture d'iam. */
    public static final String UNIT = "iam";

    /** Entités de l'unité {@value #UNIT}, dans l'ordre du {@code persistence.xml}. */
    public static final List<Class<?>> ENTITIES = List.of(AccountActivationEntity.class, AccountEntity.class,
            LoginThrottleEntity.class, RecoveryCodeEntity.class, TenantEntity.class, AuditLogEntry.class, RevokedToken.class);

    /** Entités de l'unité {@code revocation} (lecture seule, api et iam). */
    public static final List<Class<?>> REVOCATION_ENTITIES = List.of(RevokedToken.class);

    /** Réglages communs aux unités {@code iam} et {@code revocation} ({@link LocalPersistence#PROPERTIES}). */
    public static final Map<String, String> PROPERTIES = LocalPersistence.PROPERTIES;

    private IamPersistence() {
    }

    /**
     * Unité {@code iam} sur une connexion JDBC donnée (transactions locales). {@code overrides} remplace des réglages
     * (tests : {@code hibernate.hbm2ddl.auto=validate}).
     */
    public static EntityManagerFactory open(String jdbcUrl, String user, String password,
                                            Map<String, String> overrides) {
        return open(UNIT, ENTITIES, jdbcUrl, user, password, overrides);
    }

    /** Unité nommée, avec ses entités ({@link LocalPersistence#open}). */
    public static EntityManagerFactory open(String unit, List<Class<?>> entities, String jdbcUrl, String user,
                                            String password, Map<String, String> overrides) {
        return LocalPersistence.open(unit, entities, jdbcUrl, user, password, overrides);
    }

    /** Configuration hors serveur d'une unité, sans connexion ({@link LocalPersistence#configuration}). */
    public static HibernatePersistenceConfiguration configuration(String unit, List<Class<?>> entities) {
        return LocalPersistence.configuration(unit, entities);
    }
}
