package tn.medimagetrust.audit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEventType;

/**
 * Listes blanches des identifiants d'audit (revue de cohérence, constat 15) : une seule définition par champ, recopiée
 * à l'identique dans core ({@code common.audit.AuditEvent}), dans la chaîne d'api ({@link AuditEvent}) et dans le
 * {@code CHECK} de {@code db/migration/V1__audit_log.sql}. Toute divergence fait échouer ce test. Le package audit ne peut pas
 * dépendre de core (règle ArchUnit 4) : l'égalité est donc prouvée ici, dans les sources de test.
 */
class AuditIdentifiersSyncTest {

    private static final String CORE_CORRELATION = tn.medimagetrust.common.audit.AuditEvent.CORRELATION_REGEX;
    private static final String CORE_ACTOR = tn.medimagetrust.common.audit.AuditEvent.ACTOR_REGEX;
    private static final String CORE_RESOURCE = tn.medimagetrust.common.audit.AuditEvent.RESOURCE_REGEX;
    private static final String CORE_REASON = tn.medimagetrust.common.audit.AuditEvent.REASON_REGEX;

    private static String sql() throws IOException {
        return Files.readString(Path.of("db", "migration", "V1__audit_log.sql"), StandardCharsets.UTF_8);
    }

    /** Alphabet d'une expression {@code [classe]{min,max}}. */
    private static String alphabet(String regex) {
        return regex.substring(0, regex.indexOf('{'));
    }

    /** Longueur maximale d'une expression {@code [classe]{min,max}}. */
    private static int maxLength(String regex) {
        return Integer.parseInt(regex.substring(regex.indexOf(',') + 1, regex.indexOf('}')));
    }

    @Test
    @DisplayName("Corrélation et acteur : même expression dans core, dans la chaîne d'api et dans le CHECK SQL")
    void correlationAndActorAreIdentical() throws IOException {
        assertEquals(CORE_CORRELATION, AuditEvent.CORRELATION_REGEX);
        assertEquals(CORE_ACTOR, AuditEvent.ACTOR_REGEX);
        String sql = sql();
        assertTrue(sql.contains("CHECK (corr     ~ '^" + AuditEvent.CORRELATION_REGEX + "$')"), "CHECK corr");
        assertTrue(sql.contains("CHECK (actor    ~ '^" + AuditEvent.ACTOR_REGEX + "$')"), "CHECK actor");
        assertTrue(sql.contains("CHECK (resource ~ '^" + AuditEvent.RESOURCE_REGEX + "$')"), "CHECK resource");
    }

    @Test
    @DisplayName("Ressource : même alphabet ; TYPE:ressource et TYPE:motif tiennent dans les 64 caractères de la chaîne")
    void resourceFitsWithItsTypePrefix() {
        assertEquals(alphabet(CORE_RESOURCE), alphabet(AuditEvent.RESOURCE_REGEX));
        int longestType = Arrays.stream(AuditEventType.values()).mapToInt(t -> t.name().length()).max().orElseThrow();
        int longestValue = Math.max(maxLength(CORE_RESOURCE), maxLength(CORE_REASON));
        assertTrue(longestType + 1 + longestValue <= maxLength(AuditEvent.RESOURCE_REGEX),
                "préfixe TYPE: trop long pour la ressource de la chaîne");
        // Tout caractère d'un type ou d'un motif appartient à l'alphabet de la ressource de la chaîne.
        Pattern chainChar = Pattern.compile(alphabet(AuditEvent.RESOURCE_REGEX));
        Pattern reasonChar = Pattern.compile(alphabet(CORE_REASON));
        for (char c = 0; c < 128; c++) {
            String s = String.valueOf(c);
            if (reasonChar.matcher(s).matches() || c == ':') {
                assertTrue(chainChar.matcher(s).matches(), "caractère refusé par la chaîne : " + (int) c);
            }
        }
    }

    @Test
    @DisplayName("Mêmes décisions sur des valeurs limites : @, espace, retour chariot, _ dans la corrélation, 65 caractères")
    void sameDecisionsOnBoundaryValues() {
        String[] samples = {"u-1", "dr.martin@chu.example", "a b", "a\r\nb", "req_7", "req:7", "a".repeat(64),
            "a".repeat(65), "", "é"};
        for (String s : samples) {
            assertEquals(s.matches(CORE_ACTOR), s.matches(AuditEvent.ACTOR_REGEX), "acteur : " + s.length());
            assertEquals(s.matches(CORE_CORRELATION), s.matches(AuditEvent.CORRELATION_REGEX),
                    "corrélation : " + s.length());
        }
        assertTrue(!"dr.martin@chu.example".matches(AuditEvent.ACTOR_REGEX), "@ refusé dans l'acteur");
        assertTrue(!"req_7".matches(AuditEvent.CORRELATION_REGEX), "_ refusé dans la corrélation");
    }
}
