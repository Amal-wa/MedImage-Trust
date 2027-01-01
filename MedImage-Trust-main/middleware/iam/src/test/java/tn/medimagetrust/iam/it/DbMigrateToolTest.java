package tn.medimagetrust.iam.it;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.db.DbMigrate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Outil de migration ({@code db-migrate}, celui du déploiement et de la CI) sur une vraie base PostgreSQL, préparée
 * et migrée comme en production ({@link PostgresSupport}), avec le compte propriétaire des migrations :
 * <ul>
 *   <li>{@code migrate} sur une base déjà à jour ne fait rien : 0 migration, historique, version et objets du schéma
 *       inchangés ;</li>
 *   <li>{@code clean} est refusé (code 2) sans connexion, et la base garde toutes ses tables ;</li>
 *   <li>{@code validate} et {@code info} réussissent.</li>
 * </ul>
 */
@Tag("postgres")
@DisplayName("db-migrate sur PostgreSQL : migrate sans effet sur une base à jour, clean refusé, base intacte")
class DbMigrateToolTest {

    private static PostgresSupport db;
    private static String unavailable;

    @TempDir
    Path tmp;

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

    private record Run(int code, String out, String err) {
    }

    /** Fichier de connexion du propriétaire des migrations, comme /etc/medimage/flyway-medimage.conf (600). */
    private Path connection() throws IOException {
        Path f = tmp.resolve("flyway-medimage.conf");
        Files.writeString(f, "# connexion de test\nflyway.url=" + db.jdbcUrl() + "\nflyway.user=" + db.owner()
                + "\nflyway.password=" + db.password() + "\n", StandardCharsets.UTF_8);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-------"));
        }
        return f;
    }

    private Run tool(String... command) throws IOException {
        String[] args = new String[4 + command.length];
        args[0] = "--root";
        args[1] = PostgresSupport.ROOT.toString();
        args[2] = "--connection";
        args[3] = connection().toString();
        System.arraycopy(command, 0, args, 4, command.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = DbMigrate.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    /** Empreinte de l'état : historique de Flyway et objets du schéma public (noms, types, propriétaires). */
    private static String snapshot() throws SQLException {
        StringBuilder sb = new StringBuilder();
        try (Connection c = db.admin(); Statement st = c.createStatement()) {
            try (ResultSet rs = st.executeQuery("SELECT installed_rank, version, checksum, success, installed_on "
                    + "FROM flyway_schema_history ORDER BY installed_rank")) {
                while (rs.next()) {
                    sb.append(rs.getInt(1)).append('|').append(rs.getString(2)).append('|').append(rs.getInt(3))
                            .append('|').append(rs.getBoolean(4)).append('|').append(rs.getTimestamp(5)).append('\n');
                }
            }
            try (ResultSet rs = st.executeQuery("SELECT c.relname, c.relkind, pg_get_userbyid(c.relowner) "
                    + "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    + "WHERE n.nspname = 'public' ORDER BY 1, 2")) {
                while (rs.next()) {
                    sb.append(rs.getString(1)).append('|').append(rs.getString(2)).append('|')
                            .append(rs.getString(3)).append('\n');
                }
            }
        }
        return sb.toString();
    }

    private static int publicTables() throws SQLException {
        try (Connection c = db.admin(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    @DisplayName("migrate sur une base à jour : 0 migration, même version, historique et schéma inchangés")
    void migrateOnUpToDateDatabaseDoesNothing() throws Exception {
        String before = snapshot();
        int migrations = db.migration().migrationsExecuted;
        assertTrue(migrations >= 5, "la base de test a été migrée par PostgresSupport");

        Run r = tool("migrate");
        assertEquals(0, r.code(), r.err());
        assertTrue(r.out().contains("migrations_appliquees=0"), r.out());
        assertTrue(r.out().contains("version=" + migrations), r.out());
        assertEquals(before, snapshot(), "rien n'a changé : historique, objets, propriétaires");

        Run again = tool("migrate");
        assertEquals(0, again.code(), again.err());
        assertTrue(again.out().contains("migrations_appliquees=0"), again.out());
        assertEquals(before, snapshot());
    }

    @Test
    @DisplayName("clean refusé (code 2, rien sur la sortie standard), toutes les tables restent")
    void cleanRefused() throws Exception {
        int tables = publicTables();
        assertTrue(tables >= 4);
        String before = snapshot();
        Run r = tool("clean");
        assertEquals(2, r.code());
        assertEquals("", r.out());
        assertTrue(r.err().contains("clean refusée"), r.err());
        assertEquals(tables, publicTables());
        assertEquals(before, snapshot());
    }

    @Test
    @DisplayName("validate et info réussissent sur la base à jour (aucune migration en attente ni en échec)")
    void validateAndInfo() throws Exception {
        Run v = tool("validate");
        assertEquals(0, v.code(), v.err());
        assertEquals("validate=ok", v.out().strip());
        Run i = tool("info");
        assertEquals(0, i.code(), i.err());
        int n = db.migration().migrationsExecuted;
        assertTrue(i.out().startsWith(n + " migrations appliquées, dernière version V" + n), i.out());
    }
}
