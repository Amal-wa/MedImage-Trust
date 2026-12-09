package tn.medimagetrust.store;

import jakarta.persistence.PersistenceUnitTransactionType;
import org.hibernate.jpa.HibernatePersistenceConfiguration;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Unités de persistance d'api hors serveur (tests sur PostgreSQL, outils) : mêmes entités et mêmes réglages que
 * {@code META-INF/persistence.xml} (ApiPersistenceXmlTest le vérifie).
 *
 * <ul>
 *   <li>{@value #UNIT} : registres métier, source {@code MedImageDS}, compte membre de {@code api_app} ;</li>
 *   <li>{@value #AUDIT_UNIT} : service d'audit (alertes, paramètres), source {@code MedImageAuditDS}, compte membre
 *       de {@code audit_maint_role}.</li>
 * </ul>
 * Aucune connexion au démarrage, aucune action sur le schéma (migrations Flyway versionnées).
 */
public final class ApiPersistence {

    /** Unité des registres métier. */
    public static final String UNIT = "api";

    /** Unité du service d'audit. */
    public static final String AUDIT_UNIT = "audit";

    /** Entités de l'unité {@value #UNIT}, dans l'ordre du {@code persistence.xml}. */
    public static final List<Class<?>> ENTITIES = List.of(EtablissementEntity.class, ImageEntity.class,
            DecisionRoniEntity.class, DestinataireEntity.class, EmissionEntity.class, CopieRecueEntity.class,
            ClePubliqueEntity.class, TraitementEntity.class, AlerteEntity.class, ParametreEntity.class);

    /** Entités de l'unité {@value #AUDIT_UNIT}. */
    public static final List<Class<?>> AUDIT_ENTITIES = List.of(AlerteEntity.class, ParametreEntity.class);

    /** Réglages communs (identiques dans le {@code persistence.xml}). */
    public static final Map<String, String> PROPERTIES = properties();

    private ApiPersistence() {
    }

    private static Map<String, String> properties() {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("hibernate.dialect", "org.hibernate.dialect.PostgreSQLDialect");
        p.put("jakarta.persistence.database-product-name", "PostgreSQL");
        p.put("jakarta.persistence.database-major-version", "18");
        p.put("hibernate.boot.allow_jdbc_metadata_access", "false");
        p.put("jakarta.persistence.schema-generation.database.action", "none");
        p.put("hibernate.hbm2ddl.auto", "none");
        p.put("hibernate.type.json_format_mapper", JsonTexteFormatMapper.class.getName());
        return Map.copyOf(p);
    }

    /** Configuration hors serveur d'une unité, sans connexion (transactions locales). */
    public static HibernatePersistenceConfiguration configuration(String unit, List<Class<?>> entities) {
        HibernatePersistenceConfiguration c = new HibernatePersistenceConfiguration(unit)
                .transactionType(PersistenceUnitTransactionType.RESOURCE_LOCAL);
        for (Class<?> entity : entities) {
            c.managedClass(entity);
        }
        PROPERTIES.forEach(c::property);
        return c;
    }
}
