package tn.medimagetrust.common.data;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceUnitTransactionType;
import org.hibernate.jpa.HibernatePersistenceConfiguration;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Unité de persistance ouverte <b>hors serveur</b> (outils en ligne de commande, tests), pour api et iam : mêmes
 * réglages que les {@code META-INF/persistence.xml}, transactions locales. Le schéma n'est jamais créé ni modifié par
 * Hibernate : il vient des migrations Flyway.
 */
public final class LocalPersistence {

    /**
     * Réglages communs à toutes les unités : dialecte PostgreSQL 18 déclaré, aucune connexion au démarrage (un
     * déploiement sans base réussit, la première requête échoue), aucune action sur le schéma, requêtes strictes comme
     * WildFly les impose (sinon une requête refusée par le serveur passerait dans les tests).
     */
    public static final Map<String, String> PROPERTIES = properties();

    private LocalPersistence() {
    }

    private static Map<String, String> properties() {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("hibernate.dialect", "org.hibernate.dialect.PostgreSQLDialect");
        p.put("jakarta.persistence.database-product-name", "PostgreSQL");
        p.put("jakarta.persistence.database-major-version", "18");
        p.put("hibernate.boot.allow_jdbc_metadata_access", "false");
        p.put("jakarta.persistence.schema-generation.database.action", "none");
        p.put("hibernate.hbm2ddl.auto", "none");
        p.put("hibernate.jpa.compliance", "true");
        p.put("hibernate.query.jpaql_strict_compliance", "true");
        return Map.copyOf(p);
    }

    /**
     * Unité nommée, avec ses entités, sur une connexion JDBC donnée (pool interne d'Hibernate : il ouvre une connexion
     * dès la construction de l'unité). {@code overrides} remplace des réglages.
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
     * Configuration d'une unité, sans connexion. Les tests y ajoutent une source de données
     * ({@code hibernate.connection.datasource}), comme WildFly le fait avec {@code jta-data-source}.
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
