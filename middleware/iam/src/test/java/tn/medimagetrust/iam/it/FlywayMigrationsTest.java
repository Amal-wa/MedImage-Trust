package tn.medimagetrust.iam.it;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationState;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.db.testsupport.PostgresSupport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Migrations Flyway : celles de la CI et du déploiement ({@code middleware/*}{@code /db/migration}), avec la
 * configuration commune ({@code middleware/db/flyway.conf}), appliquées par le propriétaire des migrations (sans
 * superutilisateur) sur une base préparée comme en production ({@link PostgresSupport}).
 */
@Tag("postgres")
@DisplayName("Flyway : migrations appliquées une fois, second migrate sans effet, clean refusé, migration modifiée refusée")
class FlywayMigrationsTest {

    private static final Pattern NAME = Pattern.compile("V[1-9][0-9]*__[a-z0-9_]+\\.sql");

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

    private static Flyway flyway() {
        return PostgresSupport.flyway(db.jdbcUrl(), db.owner(), db.password());
    }

    /** Fichiers de migration des deux dossiers. */
    private static List<Path> migrationFiles() throws IOException {
        List<Path> files = new ArrayList<>();
        for (Path dir : PostgresSupport.MIGRATIONS) {
            try (var s = Files.list(dir)) {
                s.forEach(files::add);
            }
        }
        return files;
    }

    @Test
    @DisplayName("Configuration commune : clean interdit, nommage vérifié, pas d'ordre libre ni de ligne de base, groupe")
    void commonConfiguration() {
        Map<String, String> conf = PostgresSupport.flywayConf();
        assertEquals("true", conf.get("flyway.cleanDisabled"));
        assertEquals("true", conf.get("flyway.validateMigrationNaming"));
        assertEquals("false", conf.get("flyway.outOfOrder"));
        assertEquals("false", conf.get("flyway.baselineOnMigrate"));
        assertEquals("true", conf.get("flyway.group"));
        assertEquals("flyway_schema_history", conf.get("flyway.table"));
        var c = flyway().getConfiguration();
        assertTrue(c.isCleanDisabled());
        assertTrue(c.isValidateMigrationNaming());
        assertTrue(c.isGroup());
        assertEquals("flyway_schema_history", c.getTable());
    }

    @Test
    @DisplayName("Toutes les migrations appliquées dans l'ordre (V1 à Vn, numéros uniques sur les deux dossiers), "
            + "second migrate sans effet, validate et info sans attente ni échec")
    void appliedOnceInOrder() throws IOException {
        List<Path> files = migrationFiles();
        assertTrue(files.size() >= 5, "au moins les 5 migrations d'origine");
        for (Path f : files) {
            assertTrue(NAME.matcher(f.getFileName().toString()).matches(), "nom Flyway : " + f);
        }
        int n = files.size();
        assertEquals(n, db.migration().migrationsExecuted, "première migration : tout est appliqué");

        assertEquals(0, flyway().migrate().migrationsExecuted, "second migrate : rien à faire");
        flyway().validate();

        MigrationInfo[] all = flyway().info().all();
        assertEquals(n, all.length);
        for (int i = 0; i < all.length; i++) {
            assertEquals(String.valueOf(i + 1), all[i].getVersion().getVersion(), "versions 1 à n, sans trou");
            assertEquals(MigrationState.SUCCESS, all[i].getState(), all[i].getScript());
        }
        assertEquals(0, flyway().info().pending().length);
    }

    @Test
    @DisplayName("flyway clean refusé (cleanDisabled), base intacte")
    void cleanRefused() throws Exception {
        assertThrows(FlywayException.class, () -> flyway().clean());
        try (Connection c = db.admin(); Statement st = c.createStatement();
             ResultSet rs = st.executeQuery("SELECT count(*) FROM pg_tables WHERE schemaname = 'public' "
                     + "AND tablename IN ('account','tenant','audit_log','flyway_schema_history')")) {
            assertTrue(rs.next());
            assertEquals(4, rs.getInt(1));
        }
    }

    @Test
    @DisplayName("Migration déjà appliquée puis modifiée : validate et migrate refusés (somme de contrôle)")
    void changedMigrationRefused(@TempDir Path tmp) throws Exception {
        Path api = Files.createDirectories(tmp.resolve("api"));
        Path iam = Files.createDirectories(tmp.resolve("iam"));
        for (Path f : migrationFiles()) {
            Path dir = f.getParent().toAbsolutePath().normalize()
                    .equals(PostgresSupport.MIGRATIONS.get(0).toAbsolutePath().normalize()) ? api : iam;
            Files.copy(f, dir.resolve(f.getFileName()));
        }
        Path v1 = api.resolve("V1__audit_log.sql");
        Files.writeString(v1, Files.readString(v1, StandardCharsets.UTF_8) + "\n-- modification\nSELECT 1;\n",
                StandardCharsets.UTF_8);
        Flyway changed = Flyway.configure()
                .configuration(PostgresSupport.flywayConf())
                .dataSource(db.jdbcUrl(), db.owner(), db.password())
                .locations(Arrays.stream(new Path[] {api, iam})
                        .map(p -> "filesystem:" + p.toString().replace('\\', '/')).toArray(String[]::new))
                .load();
        assertThrows(FlywayException.class, changed::validate);
        assertThrows(FlywayException.class, changed::migrate);
    }
}
