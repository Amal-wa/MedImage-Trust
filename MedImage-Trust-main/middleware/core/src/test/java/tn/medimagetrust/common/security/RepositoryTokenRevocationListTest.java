package tn.medimagetrust.common.security;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Échec fermé de la liste de révocation (dépôt Jakarta Data), sans base : unité absente ou base en panne, {@code jti}
 * mal formé. Le comportement sur PostgreSQL réel est couvert par {@code PostgresRepositoriesTest} (iam, groupe
 * {@code postgres}).
 */
@Tag("SEC02")
@DisplayName("Liste de révocation : base en panne ou unité absente, jti douteux → jeton refusé")
class RepositoryTokenRevocationListTest {

    private static final UUID TENANT = UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04");

    /** Fabrique dont toute session échoue, comme une base injoignable. */
    private static EntityManagerFactory broken() {
        return (EntityManagerFactory) Proxy.newProxyInstance(RepositoryTokenRevocationListTest.class.getClassLoader(),
                new Class<?>[] {EntityManagerFactory.class}, (p, m, a) -> {
                    throw new PersistenceException("base injoignable");
                });
    }

    @Test
    @DisplayName("Base injoignable : isRevoked répond vrai ; revoke lève une exception (déconnexion refusée)")
    void databaseDown() {
        RepositoryTokenRevocationList list = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        assertTrue(list.isRevoked(TENANT, "AAAAAAAAAAAAAAAAAAAAAA"));
        assertThrows(IllegalStateException.class, () -> list.revoke(TENANT, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
    }

    @Test
    @DisplayName("Bean CDI hors serveur : unité de persistance non injectée → révoqué ; revoke refusé")
    void unitMissing() {
        RepositoryTokenRevocationList list = new RepositoryTokenRevocationList();
        assertTrue(list.isRevoked(TENANT, "AAAAAAAAAAAAAAAAAAAAAA"));
        assertThrows(IllegalStateException.class, () -> list.revoke(TENANT, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
    }

    @Test
    @DisplayName("jti absent, court, trop long ou hors base64url : révoqué sans requête ; revoke refusé")
    void malformedJti() {
        RepositoryTokenRevocationList list = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        for (String jti : new String[] {null, "", "court", "A".repeat(65), "jti avec espace 0000", "jti';DROP--0000"}) {
            assertTrue(list.isRevoked(TENANT, jti), String.valueOf(jti));
            assertThrows(IllegalArgumentException.class, () -> list.revoke(TENANT, jti, Instant.now()));
            assertThrows(IllegalArgumentException.class, () -> list.markUsed(TENANT, jti, Instant.now()));
        }
    }

    @Test
    @DisplayName("État des sessions : base injoignable, unité absente, compte ou instant absent ou mal formé → session fermée")
    void sessionStateFailsClosed() {
        RepositoryTokenRevocationList down = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        String account = java.util.UUID.randomUUID().toString();
        for (RepositoryTokenRevocationList list : java.util.List.of(down, new RepositoryTokenRevocationList())) {
            assertTrue(list.isSessionClosed(TENANT, account, Instant.now(), 1));
            assertTrue(list.isSessionClosed(null, account, Instant.now(), 1));
            assertTrue(list.isSessionClosed(TENANT, account, null, 1));
            assertTrue(list.isSessionClosed(TENANT, account, Instant.now(), null));
            for (String subject : new String[] {null, "", "u-7f3a9c", "1-1-1-1-1", account + " "}) {
                assertTrue(list.isSessionClosed(TENANT, subject, Instant.now(), 1), String.valueOf(subject));
            }
        }
    }

    @Test
    @DisplayName("Usage unique (markUsed) : base injoignable ou unité absente → exception (code ou rafraîchissement refusé)")
    void markUsedFailsClosed() {
        RepositoryTokenRevocationList down = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        assertThrows(IllegalStateException.class, () -> down.markUsed(TENANT, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
        assertThrows(IllegalStateException.class,
                () -> new RepositoryTokenRevocationList().markUsed(TENANT, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
        assertThrows(IllegalArgumentException.class, () -> down.markUsed(TENANT, "AAAAAAAAAAAAAAAAAAAAAA", null));
    }

    @Test
    @DisplayName("Tenant absent : révoqué sans requête ; revoke et markUsed refusés")
    void tenantMissing() {
        RepositoryTokenRevocationList list = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        assertTrue(list.isRevoked(null, "AAAAAAAAAAAAAAAAAAAAAA"));
        assertThrows(IllegalArgumentException.class, () -> list.revoke(null, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
        assertThrows(IllegalArgumentException.class,
                () -> list.markUsed(null, "AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
    }
}
