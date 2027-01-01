package tn.medimagetrust.iam.data;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.security.RepositoryTokenRevocationList;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Base absente au démarrage : les unités se construisent sans se connecter (dialecte déclaré, aucun accès aux
 * métadonnées JDBC), sur une source de données comme celle que WildFly fournit ({@code jta-data-source}) ; la première
 * requête échoue, fermée.
 */
@Tag("SEC02")
@DisplayName("Base absente au démarrage : unité construite, première requête refusée (échec fermé)")
class NoDatabaseAtStartupTest {

    /** Unité sur une source dont le serveur n'existe pas (port 1 : connexion refusée immédiatement). */
    static EntityManagerFactory withoutDatabase(String unit, List<Class<?>> entities) {
        PGSimpleDataSource absent = new PGSimpleDataSource();
        absent.setURL("jdbc:postgresql://127.0.0.1:1/absente");
        absent.setConnectTimeout(1);
        return IamPersistence.configuration(unit, entities)
                .property("hibernate.connection.datasource", absent)
                .createEntityManagerFactory();
    }

    /** Tenant quelconque (canonique) : sans base, tout est refusé quel que soit le tenant. */
    private static final UUID T = UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04");

    @Test
    @DisplayName("Unité iam sans base : construite ; magasin, audit et révocation refusent (exception ou révoqué)")
    void iamUnitWithoutDatabase() {
        try (EntityManagerFactory emf = withoutDatabase(IamPersistence.UNIT, IamPersistence.ENTITIES)) {
            RepositoryIamStore store = new RepositoryIamStore(() -> emf);
            assertThrows(RepositoryIamStore.IamStoreException.class, () -> store.findAccountByLogin(T, "compte-a"));
            assertThrows(RepositoryIamStore.IamStoreException.class,
                    () -> store.advanceTotpStep(T, UUID.randomUUID(), 1));
            assertThrows(IllegalStateException.class, () -> new RepositoryAuditSink(() -> emf).record(
                    new AuditEvent(T, AuditEventType.LOGIN_SUCCESS, Instant.now(), "none", "u-1", null,
                            AuditOutcome.SUCCESS, "x")));
            RepositoryTokenRevocationList list = new RepositoryTokenRevocationList(() -> emf);
            assertTrue(list.isRevoked(T, "AAAAAAAAAAAAAAAAAAAAAA"));
            assertThrows(IllegalStateException.class, () -> list.revoke(T, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
        }
    }

    @Test
    @DisplayName("Unité revocation (api) sans base : construite ; tout jeton est révoqué")
    void revocationUnitWithoutDatabase() {
        try (EntityManagerFactory emf = withoutDatabase("revocation", IamPersistence.REVOCATION_ENTITIES)) {
            assertTrue(new RepositoryTokenRevocationList(() -> emf).isRevoked(T, "AAAAAAAAAAAAAAAAAAAAAA"));
        }
    }
}
