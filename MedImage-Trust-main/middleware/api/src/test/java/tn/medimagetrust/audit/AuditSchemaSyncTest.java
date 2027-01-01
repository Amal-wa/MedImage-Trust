package tn.medimagetrust.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * SEC09 : le schéma PostgreSQL (db/migration/V1__audit_log.sql) doit rester synchronisé avec le code Java.
 * Si on ajoute un EventType ou un Result sans mettre à jour les CHECK SQL, la CI devient rouge
 * (sinon la base refuserait des événements que Java accepte).
 */
class AuditSchemaSyncTest {

    private static final Path SQL = Path.of("db", "migration", "V1__audit_log.sql");

    private static String sql() throws IOException {
        return Files.readString(SQL, StandardCharsets.UTF_8);
    }

    /** Valeurs entre apostrophes de la liste « colonne IN ( ... ) » d'un CHECK. */
    private static Set<String> checkList(String sql, String column) {
        Matcher m = Pattern.compile("\\b" + column + "\\s+TEXT\\s+NOT NULL\\s+CHECK \\(" + column + " IN \\(([^)]*)\\)")
                .matcher(sql);
        assertTrue(m.find(), "CHECK introuvable pour la colonne " + column);
        Set<String> values = new TreeSet<>();
        Matcher v = Pattern.compile("'([A-Z_]+)'").matcher(m.group(1));
        while (v.find()) {
            values.add(v.group(1));
        }
        return values;
    }

    /** Liste de la dernière migration qui définit la contrainte sur {@code type} : V1, puis celles qui la remplacent. */
    private static Set<String> latestTypes() throws IOException {
        Set<String> types = checkList(sql(), "type");
        Pattern replaced = Pattern.compile("ADD CONSTRAINT audit_log_type_check CHECK \\(type IN \\(([^)]*)\\)");
        try (Stream<Path> files = Files.list(SQL.getParent())) {
            for (Path file : files.sorted(Comparator.comparingInt(AuditSchemaSyncTest::version)).toList()) {
                Matcher m = replaced.matcher(Files.readString(file, StandardCharsets.UTF_8));
                while (m.find()) {
                    types = new TreeSet<>();
                    Matcher v = Pattern.compile("'([A-Z_]+)'").matcher(m.group(1));
                    while (v.find()) {
                        types.add(v.group(1));
                    }
                }
            }
        }
        return types;
    }

    private static int version(Path migration) {
        String name = migration.getFileName().toString();
        return Integer.parseInt(name.substring(1, name.indexOf("__")));
    }

    @Test
    void typesSqlEgauxAEventType() throws IOException {
        Set<String> java = new TreeSet<>();
        Arrays.stream(EventType.values()).forEach(t -> java.add(t.name()));
        assertEquals(java, latestTypes());
    }

    @Test
    void resultatsSqlEgauxAResult() throws IOException {
        Set<String> java = new TreeSet<>();
        Arrays.stream(Result.values()).forEach(r -> java.add(r.name()));
        assertEquals(java, checkList(sql(), "result"));
    }

    @Test
    void roleApplicatifSansUpdateNiDelete() throws IOException {
        String s = sql();
        assertTrue(s.contains("GRANT  SELECT, INSERT ON audit_log TO app_role"));
        assertTrue(!Pattern.compile("GRANT[^;]*\\b(UPDATE|DELETE|TRUNCATE|ALL)\\b[^;]*TO\\s+app_role").matcher(s).find(),
                "app_role ne doit jamais recevoir UPDATE, DELETE ou TRUNCATE");
    }
}
