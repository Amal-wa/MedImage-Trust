package tn.medimagetrust.common.security;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Instant;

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
        assertTrue(list.isRevoked("AAAAAAAAAAAAAAAAAAAAAA"));
        assertThrows(IllegalStateException.class, () -> list.revoke("AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
    }

    @Test
    @DisplayName("Bean CDI hors serveur : unité de persistance non injectée → révoqué ; revoke refusé")
    void unitMissing() {
        RepositoryTokenRevocationList list = new RepositoryTokenRevocationList();
        assertTrue(list.isRevoked("AAAAAAAAAAAAAAAAAAAAAA"));
        assertThrows(IllegalStateException.class, () -> list.revoke("AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
    }

    @Test
    @DisplayName("jti absent, court, trop long ou hors base64url : révoqué sans requête ; revoke refusé")
    void malformedJti() {
        RepositoryTokenRevocationList list = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        for (String jti : new String[] {null, "", "court", "A".repeat(65), "jti avec espace 0000", "jti';DROP--0000"}) {
            assertTrue(list.isRevoked(jti), String.valueOf(jti));
            assertThrows(IllegalArgumentException.class, () -> list.revoke(jti, Instant.now()));
            assertThrows(IllegalArgumentException.class, () -> list.markUsed(jti, Instant.now()));
        }
    }

    @Test
    @DisplayName("Usage unique (markUsed) : base injoignable ou unité absente → exception (code ou rafraîchissement refusé)")
    void markUsedFailsClosed() {
        RepositoryTokenRevocationList down = new RepositoryTokenRevocationList(
                RepositoryTokenRevocationListTest::broken);
        assertThrows(IllegalStateException.class, () -> down.markUsed("AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
        assertThrows(IllegalStateException.class,
                () -> new RepositoryTokenRevocationList().markUsed("AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
        assertThrows(IllegalArgumentException.class, () -> down.markUsed("AAAAAAAAAAAAAAAAAAAAAA", null));
    }
}
