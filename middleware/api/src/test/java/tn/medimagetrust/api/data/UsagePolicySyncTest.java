package tn.medimagetrust.api.data;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.common.limit.ImportQuota;
import tn.medimagetrust.common.limit.RequestFamily;
import tn.medimagetrust.dicom.DicomReader;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Listes et bornes écrites à la fois en SQL (V16, V17) et en Java : un seul côté changé fait échouer ce test. */
@DisplayName("Alertes et limites : SQL et Java d'accord")
class UsagePolicySyncTest {

    private static String sql(String file) throws Exception {
        return Files.readString(Path.of("db", "migration", file), StandardCharsets.UTF_8);
    }

    private static Set<String> list(String sql, String before) {
        Matcher m = Pattern.compile(Pattern.quote(before) + "([^)]*)\\)").matcher(sql);
        assertTrue(m.find(), before);
        return Arrays.stream(m.group(1).split(",")).map(v -> v.replace("'", "").strip())
                .collect(Collectors.toCollection(TreeSet::new));
    }

    @Test
    @DisplayName("Bornes des quotas ; le plus gros fichier accepté tient toujours dans un quota de volume")
    void quotaBounds() throws Exception {
        String sql = sql("V17__usage_limits.sql");
        for (ImportQuota q : ImportQuota.values()) {
            assertTrue(sql.contains("CHECK (" + q.column() + " BETWEEN " + q.min() + " AND " + q.max() + ")"), q.name());
            assertTrue(q.accepts(q.standard()), q.name());
        }
        assertEquals(DicomReader.MAX_FILE_BYTES, ImportQuota.MIB_PER_ACCOUNT.min() * 1024L * 1024L);
        assertEquals(DicomReader.MAX_FILE_BYTES, ImportQuota.MIB_PER_TENANT.min() * 1024L * 1024L);
    }

    @Test
    @DisplayName("Familles de requêtes, règles d'alerte")
    void lists() throws Exception {
        Set<String> families = Arrays.stream(RequestFamily.values()).map(RequestFamily::code)
                .collect(Collectors.toCollection(TreeSet::new));
        families.add("quota"); // refus d'un quota d'import, pas une famille de requêtes
        assertEquals(families, list(sql("V17__usage_limits.sql"), "CHECK (family IN ("));
        Set<String> rules = list(sql("V19__operational_alerts.sql"), "CHECK (rule IN (");
        assertEquals(Set.of("A1", "A1B", "A2", "A3", "A4", "A5", "ORIGIN_FAILURES", "SUCCESS_AFTER_FAILURES", "LIMIT_EXCEEDED",
                "EMISSION_LIMITED", "REJECTIONS_SURGE", "SERVER_ERRORS", "QUEUE_SATURATED"), rules);
        rules.forEach(AlertRule::valueOf);
    }
}
