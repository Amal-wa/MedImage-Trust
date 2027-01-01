package tn.medimagetrust.db;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Outil de migration sans base : commandes refusées (clean d'abord), arguments, configuration commune et fichier de
 * connexion. Le comportement sur une vraie base (migrate sans effet sur une base à jour) est testé dans iam
 * ({@code DbMigrateToolTest}, groupe {@code postgres}).
 */
@DisplayName("db-migrate : clean et commandes hors liste refusés, configuration et connexion contrôlées")
class DbMigrateTest {

    /** Racine du dépôt : surefire travaille dans middleware/db. */
    private static final Path ROOT = Path.of("..", "..");

    private record Run(int code, String out, String err) {
    }

    private static Run run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = DbMigrate.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(code, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    /** Fichier de connexion lisible par son seul propriétaire (POSIX), vers un port où rien n'écoute. */
    private static Path connection(Path dir, String content) throws IOException {
        Path f = dir.resolve("flyway-test.conf");
        Files.writeString(f, content, StandardCharsets.UTF_8);
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-------"));
        }
        return f;
    }

    private static final String UNREACHABLE = """
            flyway.url=jdbc:postgresql://127.0.0.1:1/aucune
            flyway.user=personne
            flyway.password=
            """;

    @ParameterizedTest
    @ValueSource(strings = {"clean", "CLEAN", "Clean"})
    @DisplayName("clean refusé avant toute lecture et toute connexion (code 2), quelle que soit la casse")
    void cleanRefused(String clean, @TempDir Path tmp) {
        // Fichier de connexion absent : le refus vient avant toute lecture.
        Run r = run("--root", ROOT.toString(), "--connection", tmp.resolve("absent").toString(), clean);
        assertEquals(DbMigrate.USAGE, r.code());
        assertTrue(r.err().contains("clean refusée"), r.err());
        assertEquals("", r.out());
    }

    @Test
    @DisplayName("clean refusé même placé avant les options ou après une autre commande")
    void cleanRefusedAnywhere(@TempDir Path tmp) {
        assertEquals(DbMigrate.USAGE, run("clean", "--root", ".", "--connection", "x").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "migrate", "clean").code());
    }

    @ParameterizedTest
    @ValueSource(strings = {"baseline", "repair", "undo", "drop", "migrate;clean", ""})
    @DisplayName("Commande hors de validate, migrate, info : refusée (code 2)")
    void otherCommandsRefused(String command, @TempDir Path tmp) throws IOException {
        Run r = run("--root", ROOT.toString(), "--connection", connection(tmp, UNREACHABLE).toString(), command);
        assertEquals(DbMigrate.USAGE, r.code(), r.err());
    }

    @Test
    @DisplayName("Arguments : racine, connexion et commande obligatoires ; options réservées à leur commande")
    void arguments() {
        assertEquals(DbMigrate.USAGE, run("migrate").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "migrate").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "migrate", "info").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "migrate", "--pending-ok").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "validate", "--target", "2").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "migrate", "--target", "0").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "migrate", "--target", "1;").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection", "x", "migrate", "--outputType=json").code());
        assertEquals(DbMigrate.USAGE, run("--root", ".", "--connection").code());
    }

    @Test
    @DisplayName("Configuration commune du dépôt : clean interdit, nommage vérifié, groupe ; Flyway la prend telle quelle")
    void commonConfiguration() {
        Map<String, String> conf = DbMigrate.readConf(ROOT.resolve(DbMigrate.CONF));
        assertEquals("true", conf.get("flyway.cleanDisabled"));
        assertEquals("true", conf.get("flyway.validateMigrationNaming"));
        assertEquals("true", conf.get("flyway.group"));
        assertEquals("false", conf.get("flyway.outOfOrder"));
        assertEquals("false", conf.get("flyway.baselineOnMigrate"));
        var c = DbMigrate.configuration(ROOT);
        assertTrue(c.isCleanDisabled());
        assertTrue(c.isValidateMigrationNaming());
        assertTrue(c.isGroup());
        assertFalse(c.isOutOfOrder());
        assertFalse(c.isBaselineOnMigrate());
        assertEquals(DbMigrate.MIGRATION_DIRS.size(), c.getLocations().length);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "flyway.cleanDisabled=false\n",
            "flyway.group=true\n",
            "flyway.cleanDisabled=true\nflyway.url=jdbc:postgresql://localhost/medimage\n",
            "flyway.cleanDisabled=true\nflyway.password=x\n",
            "flyway.cleanDisabled=true\nflyway.locations=filesystem:/tmp\n",
            "flyway.cleanDisabled=true\nflyway.cleanDisabled=false\n",
            "flyway.cleanDisabled=true\ncleanDisabled=false\n"})
    @DisplayName("Configuration refusée : clean permis ou absent, clé d'environnement, doublon, ligne mal formée")
    void badConfigurationRefused(String content, @TempDir Path tmp) throws IOException {
        Path conf = Files.createDirectories(tmp.resolve("middleware/db")).resolve("flyway.conf");
        Files.writeString(conf, content, StandardCharsets.UTF_8);
        assertThrows(IllegalStateException.class, () -> DbMigrate.readConf(conf));
        for (String dir : DbMigrate.MIGRATION_DIRS) {
            Files.createDirectories(tmp.resolve(dir));
        }
        Run r = run("--root", tmp.toString(), "--connection", connection(tmp, UNREACHABLE).toString(), "info");
        assertEquals(DbMigrate.FAILURE, r.code());
        assertFalse(r.err().contains("127.0.0.1:1"), "aucune connexion tentée : " + r.err());
    }

    @Test
    @DisplayName("Fichier de connexion : clés autres que url, user, password refusées, sans recopier la ligne")
    void connectionFileKeys(@TempDir Path tmp) throws IOException {
        Path f = connection(tmp, UNREACHABLE + "flyway.cleanDisabled=false\n");
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> DbMigrate.readConnection(f));
        assertFalse(e.getMessage().contains("cleanDisabled=false"));
        Path secret = connection(tmp, "flyway.url=jdbc:postgresql://localhost/m\nflyway.user=u\nmot-de-passe-secret\n");
        e = assertThrows(IllegalStateException.class, () -> DbMigrate.readConnection(secret));
        assertFalse(e.getMessage().contains("mot-de-passe-secret"), "ligne jamais recopiée");
        Path incomplete = connection(tmp, "flyway.url=jdbc:postgresql://localhost/m\nflyway.user=u\n");
        assertThrows(IllegalStateException.class, () -> DbMigrate.readConnection(incomplete));
        Path otherDriver = connection(tmp, "flyway.url=jdbc:h2:mem:x\nflyway.user=u\nflyway.password=p\n");
        assertThrows(IllegalStateException.class, () -> DbMigrate.readConnection(otherDriver));
        var ok = DbMigrate.readConnection(connection(tmp, "flyway.url=jdbc:postgresql://localhost/m\n"
                + "flyway.user=u\nflyway.password=p\n"));
        assertFalse(ok.toString().contains("p]"), "mot de passe absent de toString");
    }

    @Test
    @DisplayName("Fichier de connexion lisible par le groupe ou les autres : refusé (POSIX)")
    void connectionFileMode(@TempDir Path tmp) throws IOException {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
                "système sans droits POSIX (Windows) : contrôle fait en CI");
        Path f = connection(tmp, UNREACHABLE);
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rw-r-----"));
        assertThrows(IllegalStateException.class, () -> DbMigrate.readConnection(f));
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("r--------"));
        DbMigrate.readConnection(f);
    }

    @Test
    @DisplayName("Base injoignable : échec (code 1), message sur la sortie d'erreur, rien sur la sortie standard")
    void unreachableDatabase(@TempDir Path tmp) throws IOException {
        Run r = run("--root", ROOT.toString(), "--connection", connection(tmp, UNREACHABLE).toString(), "info");
        assertEquals(DbMigrate.FAILURE, r.code());
        assertEquals("", r.out());
        assertTrue(r.err().startsWith("ERREUR") || r.err().contains("ERREUR"), r.err());
    }
}
