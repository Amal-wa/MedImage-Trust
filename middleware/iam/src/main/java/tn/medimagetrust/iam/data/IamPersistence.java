package tn.medimagetrust.iam.data;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceUnitTransactionType;
import org.hibernate.jpa.HibernatePersistenceConfiguration;
import tn.medimagetrust.common.security.data.RevokedToken;
import tn.medimagetrust.iam.audit.data.AuditLogEntry;
import tn.medimagetrust.iam.store.data.AccountEntity;
import tn.medimagetrust.iam.store.data.AuthCodeEntity;
import tn.medimagetrust.iam.store.data.RecoveryCodeEntity;
import tn.medimagetrust.iam.store.data.RefreshTokenEntity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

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
    public static final List<Class<?>> ENTITIES = List.of(AccountEntity.class, AuthCodeEntity.class,
            RefreshTokenEntity.class, RecoveryCodeEntity.class, AuditLogEntry.class, RevokedToken.class);

    /** Entités de l'unité {@code revocation} (lecture seule, api et iam). */
    public static final List<Class<?>> REVOCATION_ENTITIES = List.of(RevokedToken.class);

    /**
     * Réglages communs aux unités {@code iam} et {@code revocation} (api et iam) : dialecte PostgreSQL 18 déclaré,
     * aucune connexion au démarrage (un déploiement sans base réussit, la première requête échoue), aucune action sur
     * le schéma.
     */
    public static final Map<String, String> PROPERTIES = properties();

    private IamPersistence() {
    }

    private static Map<String, String> properties() {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("hibernate.dialect", "org.hibernate.dialect.PostgreSQLDialect");
        p.put("jakarta.persistence.database-product-name", "PostgreSQL");
        p.put("jakarta.persistence.database-major-version", "18");
        p.put("hibernate.boot.allow_jdbc_metadata_access", "false");
        p.put("jakarta.persistence.schema-generation.database.action", "none");
        p.put("hibernate.hbm2ddl.auto", "none");
        return Map.copyOf(p);
    }

    /**
     * Unité {@code iam} sur une connexion JDBC donnée (transactions locales). {@code overrides} remplace des réglages
     * (tests : {@code hibernate.hbm2ddl.auto=validate}).
     */
    public static EntityManagerFactory open(String jdbcUrl, String user, String password,
                                            Map<String, String> overrides) {
        return open(UNIT, ENTITIES, jdbcUrl, user, password, overrides);
    }

    /**
     * Unité nommée, avec ses entités, sur une connexion JDBC donnée (transactions locales, réglages communs, pool
     * interne d'Hibernate : il ouvre une connexion dès la construction de l'unité).
     */
    public static EntityManagerFactory open(String unit, List<Class<?>> entities, String jdbcUrl, String user,
                                            String password, Map<String, String> overrides) {
        Objects.requireNonNull(jdbcUrl, "jdbcUrl");
        Objects.requireNonNull(user, "user");
        Objects.requireNonNull(password, "password");
        HibernatePersistenceConfiguration c = configuration(unit, entities)
                .jdbcUrl(jdbcUrl)
                .jdbcCredentials(user, password)
                .property("hibernate.connection.pool_size", "1");
        overrides.forEach(c::property);
        return c.createEntityManagerFactory();
    }

    /**
     * Configuration hors serveur d'une unité, sans connexion : entités, réglages communs, transactions locales. Les
     * tests y ajoutent une source de données ({@code hibernate.connection.datasource}), comme WildFly le fait avec
     * {@code jta-data-source}.
     */
    public static HibernatePersistenceConfiguration configuration(String unit, List<Class<?>> entities) {
        HibernatePersistenceConfiguration c = new HibernatePersistenceConfiguration(unit)
                .transactionType(PersistenceUnitTransactionType.RESOURCE_LOCAL)
                .property("hibernate.type.json_format_mapper", NoJsonFormatMapper.class.getName());
        for (Class<?> entity : entities) {
            c.managedClass(entity);
        }
        PROPERTIES.forEach(c::property);
        return c;
    }
}
