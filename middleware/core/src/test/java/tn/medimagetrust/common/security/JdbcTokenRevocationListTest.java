package tn.medimagetrust.common.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.lang.reflect.Proxy;
import java.sql.SQLException;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Échec fermé de la liste de révocation JDBC, sans base : source introuvable ou en panne, {@code jti} mal formé. Le
 * comportement sur PostgreSQL réel est couvert par {@code JdbcPostgresTest} (iam, groupe {@code postgres}).
 */
@Tag("SEC02")
@DisplayName("Liste de révocation JDBC : base en panne ou introuvable, jti douteux → jeton refusé")
class JdbcTokenRevocationListTest {

    private static DataSource broken() {
        return (DataSource) Proxy.newProxyInstance(JdbcTokenRevocationListTest.class.getClassLoader(),
                new Class<?>[] {DataSource.class}, (p, m, a) -> {
                    if (m.getName().equals("getConnection")) {
                        throw new SQLException("base injoignable");
                    }
                    throw new UnsupportedOperationException(m.getName());
                });
    }

    @Test
    @DisplayName("Base injoignable : isRevoked répond vrai ; revoke lève une exception (déconnexion refusée)")
    void databaseDown() {
        JdbcTokenRevocationList list = new JdbcTokenRevocationList(broken());
        assertTrue(list.isRevoked("AAAAAAAAAAAAAAAAAAAAAA"));
        assertThrows(IllegalStateException.class, () -> list.revoke("AAAAAAAAAAAAAAAAAAAAAA", Instant.now()));
    }

    @Test
    @DisplayName("Bean CDI hors serveur : source JNDI introuvable → révoqué")
    void jndiMissing() {
        assertTrue(new JdbcTokenRevocationList().isRevoked("AAAAAAAAAAAAAAAAAAAAAA"));
    }

    @Test
    @DisplayName("jti absent, court, trop long ou hors base64url : révoqué sans requête ; revoke refusé")
    void malformedJti() {
        JdbcTokenRevocationList list = new JdbcTokenRevocationList(broken());
        for (String jti : new String[] {null, "", "court", "A".repeat(65), "jti avec espace 0000", "jti';DROP--0000"}) {
            assertTrue(list.isRevoked(jti), String.valueOf(jti));
            assertThrows(IllegalArgumentException.class, () -> list.revoke(jti, Instant.now()));
        }
    }
}
