package tn.medimagetrust.iam.it;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.db.testsupport.PostgresSupport;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Comptes de l'application et de l'outil d'administration (appartenances de {@code middleware/db/roles.conf}, base
 * préparée comme en production par {@link PostgresSupport}) : aucun droit sur la structure.
 *
 * <ol>
 *   <li>aucun DDL : {@code CREATE TABLE} (schéma public et table temporaire), {@code CREATE FUNCTION},
 *       {@code ALTER TABLE}, {@code DROP TABLE} refusés ({@code 42501}) ;</li>
 *   <li>la sécurité au niveau des lignes ne se désactive pas : {@code DISABLE ROW LEVEL SECURITY},
 *       {@code NO FORCE ROW LEVEL SECURITY} et {@code DROP POLICY} refusés ; {@code row_security = off} fait échouer
 *       la lecture au lieu de la contourner ;</li>
 *   <li>ni {@code BYPASSRLS}, ni superutilisateur, ni {@code CREATEROLE}, ni {@code CREATEDB}, ni pour le compte ni
 *       pour aucun rôle dont il est membre.</li>
 * </ol>
 */
@Tag("postgres")
@DisplayName("Rôles applicatifs : aucun DDL, sécurité au niveau des lignes non désactivable, aucun BYPASSRLS")
class DatabaseRolesTest {

    /** Privilège insuffisant (le refus attendu, et pas une autre erreur). */
    private static final String INSUFFICIENT_PRIVILEGE = "42501";

    /** Tables métier d'api (V7 à V10), alertes et limites (V16, V17), toutes cloisonnées par tenant ; erreurs 5xx (V20), à la plateforme. */
    private static final List<String> API_TABLES = List.of("analysis_accusation", "analysis_result",
            "capability", "emission", "image", "kek_key", "processing_job", "protocol", "reception", "recipient",
            "roni_decision", "signing_key", "tenant_exchange", "tenant_issuer", "tenant_policy", "verification_result",
            "security_counter", "security_alert", "audit_refusal_budget", "usage_counter", "import_usage",
            "server_error_minute");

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

    private static Connection as(String role) throws SQLException {
        return db.dataSource(role).getConnection();
    }

    private static void refused(Connection c, String sql) {
        SQLException e = assertThrows(SQLException.class, () -> {
            try (Statement st = c.createStatement()) {
                st.execute(sql);
            }
        }, sql);
        assertEquals(INSUFFICIENT_PRIVILEGE, e.getSQLState(), sql + " : " + e.getMessage());
    }

    @Tag("SEC-A02")
    @Tag("SEC-A08")
    @ParameterizedTest(name = "compte {0}")
    @ValueSource(strings = {"iam", "api", "admin"})
    @DisplayName("SEC-A02 1. Aucun DDL : CREATE, ALTER, DROP refusés")
    void noDdl(String role) throws SQLException {
        try (Connection c = as(role)) {
            refused(c, "CREATE TABLE public.intrus (id int)");
            refused(c, "CREATE TEMP TABLE intrus (id int)");
            refused(c, "CREATE FUNCTION public.intrus() RETURNS int LANGUAGE sql AS 'SELECT 1'");
            for (String table : List.of("account", "account_activation", "audit_log", "tenant", "revoked_token",
                    "login_throttle")) {
                refused(c, "ALTER TABLE public." + table + " ADD COLUMN intrus int");
                refused(c, "DROP TABLE public." + table);
            }
            for (String table : API_TABLES) {
                refused(c, "ALTER TABLE public." + table + " ADD COLUMN intrus int");
                refused(c, "DROP TABLE public." + table);
                refused(c, "DELETE FROM public." + table);
                refused(c, "TRUNCATE public." + table);
            }
            refused(c, "ALTER FUNCTION public.medimage_current_tenant() OWNER TO CURRENT_USER");
        }
    }

    @ParameterizedTest(name = "compte {0}")
    @ValueSource(strings = {"iam", "api", "admin"})
    @DisplayName("2. Sécurité au niveau des lignes : ni désactivable, ni contournable par row_security = off")
    void rowLevelSecurityStays(String role) throws SQLException {
        try (Connection c = as(role)) {
            for (String table : List.of("account", "account_activation", "recovery_code", "revoked_token",
                    "login_throttle", "audit_log")) {
                refused(c, "ALTER TABLE public." + table + " DISABLE ROW LEVEL SECURITY");
                refused(c, "ALTER TABLE public." + table + " NO FORCE ROW LEVEL SECURITY");
            }
            for (String table : API_TABLES) {
                refused(c, "ALTER TABLE public." + table + " DISABLE ROW LEVEL SECURITY");
                refused(c, "ALTER TABLE public." + table + " NO FORCE ROW LEVEL SECURITY");
            }
            refused(c, "DROP POLICY account_tenant ON public.account");
            refused(c, "CREATE POLICY intrus ON public.account USING (true)");
        }
        // row_security = off : PostgreSQL refuse la requête que la politique filtrerait (42501), sans rien montrer.
        try (Connection c = as("iam"); Statement st = c.createStatement()) {
            st.execute("SET row_security = off");
            refused(c, "SELECT count(*) FROM public.account");
        }
        try (Connection c = db.admin(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace "
                     + "AND relname IN ('account','recovery_code','revoked_token','login_throttle','audit_log') "
                     + "AND relrowsecurity AND relforcerowsecurity ORDER BY relname")) {
            List<String> protectedTables = new ArrayList<>();
            while (rs.next()) {
                protectedTables.add(rs.getString(1));
            }
            assertEquals(List.of("account", "audit_log", "login_throttle", "recovery_code", "revoked_token"),
                    protectedTables, "ENABLE + FORCE toujours en place");
        }
        // Règle générale : toute table du schéma, présente ou future, est cloisonnée, sauf le registre des tenants et
        // l'historique de Flyway.
        try (Connection c = db.admin(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace "
                     + "AND relkind IN ('r', 'p') AND NOT (relrowsecurity AND relforcerowsecurity) "
                     + "AND relname NOT LIKE 'flyway%' ORDER BY relname")) {
            List<String> open = new ArrayList<>();
            while (rs.next()) {
                open.add(rs.getString(1));
            }
            assertEquals(List.of("tenant"), open, "aucune autre table sans ENABLE + FORCE");
        }
    }

    @Tag("SEC-A02")
    @ParameterizedTest(name = "compte {0}")
    @ValueSource(strings = {"iam", "api", "admin"})
    @DisplayName("SEC-A02 3. Ni BYPASSRLS, ni superutilisateur, ni CREATEROLE, ni CREATEDB (compte et rôles dont il est membre)")
    void noBypassRls(String role) throws SQLException {
        try (Connection c = as(role);
             PreparedStatement ps = c.prepareStatement("SELECT r.rolname FROM pg_roles r "
                     + "WHERE pg_has_role(current_user, r.oid, 'MEMBER') "
                     + "AND (r.rolbypassrls OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)");
             ResultSet rs = ps.executeQuery()) {
            List<String> privileged = new ArrayList<>();
            while (rs.next()) {
                privileged.add(rs.getString(1));
            }
            assertEquals(List.of(), privileged);
        }
        try (Connection c = as(role); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SHOW is_superuser")) {
            assertTrue(rs.next());
            assertEquals("off", rs.getString(1));
        }
    }

    @ParameterizedTest(name = "compte {0}")
    @ValueSource(strings = {"iam", "api", "admin"})
    @DisplayName("Test du test : le propriétaire des migrations, lui, peut faire du DDL (le refus vient des droits)")
    void ownerCanDdl(String role) throws SQLException {
        try (Connection c = java.sql.DriverManager.getConnection(db.jdbcUrl(), db.owner(), db.password());
             Statement st = c.createStatement()) {
            c.setAutoCommit(false);
            st.execute("CREATE TABLE public.essai_" + role + " (id int)");
            c.rollback();
        }
        try (Connection c = as(role); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")) {
            assertTrue(rs.next());
            assertFalse(rs.getBoolean(1));
        }
    }
}
