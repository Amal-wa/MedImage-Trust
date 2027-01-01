package tn.medimagetrust.iam.it;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.iam.data.IamPersistence;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Les entités correspondent au schéma des migrations Flyway ({@code api/db/migration}, {@code iam/db/migration},
 * appliquées par {@link PostgresSupport}) : Hibernate valide chaque unité ({@code hibernate.hbm2ddl.auto=validate}) sur
 * PostgreSQL 18, avec le compte de l'application concernée. Le schéma n'est jamais créé par Hibernate : en production,
 * {@code hbm2ddl.auto=none} ({@code PersistenceXmlTest}).
 */
@Tag("postgres")
@DisplayName("Schéma : les entités des unités iam et revocation correspondent aux fichiers SQL (validate)")
class SchemaValidationTest {

    /**
     * Validation : seule exception aux réglages communs, qui interdisent tout accès au démarrage. Les deux clés : le
     * réglage Jakarta Persistence ({@code none} dans les réglages communs) l'emporte sur celui d'Hibernate.
     */
    private static final Map<String, String> VALIDATE = Map.of("hibernate.hbm2ddl.auto", "validate",
            "jakarta.persistence.schema-generation.database.action", "validate",
            "hibernate.boot.allow_jdbc_metadata_access", "true");

    private static PostgresSupport db;
    private static String unavailable;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
        }
    }

    @BeforeEach
    void requireDatabase() {
        Assumptions.assumeTrue(unavailable == null, unavailable);
    }

    @AfterAll
    static void close() throws Exception {
        if (db != null) {
            db.close();
        }
    }

    @Test
    @DisplayName("Unité iam (compte iam_app) : toutes les entités valident contre le schéma")
    void iamUnitMatchesSchema() {
        try (EntityManagerFactory emf = IamPersistence.open(db.jdbcUrl(), db.user("iam"), db.password(), VALIDATE)) {
            emf.getMetamodel();
        }
    }

    @Test
    @DisplayName("Unité revocation (compte revocation_reader, comme api) : RevokedToken valide contre le schéma")
    void revocationUnitMatchesSchema() {
        try (EntityManagerFactory emf = IamPersistence.open("revocation", IamPersistence.REVOCATION_ENTITIES,
                db.jdbcUrl(), db.user("api"), db.password(), VALIDATE)) {
            emf.getMetamodel();
        }
    }

    /** Entité fautive : colonne absente du schéma. */
    @Entity(name = "CompteFautif")
    @Table(name = "account")
    static class WrongAccount {
        @Id
        @Column(name = "id")
        UUID id;

        @Column(name = "colonne_absente")
        String absent;
    }

    @Test
    @DisplayName("Test du test : une entité qui ne correspond pas au schéma fait échouer la validation")
    void mismatchIsDetected() {
        assertThrows(RuntimeException.class, () -> IamPersistence.open("fautive", List.of(WrongAccount.class),
                db.jdbcUrl(), db.user("iam"), db.password(), VALIDATE).close());
    }
}
