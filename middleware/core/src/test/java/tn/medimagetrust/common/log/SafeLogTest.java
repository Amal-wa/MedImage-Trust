package tn.medimagetrust.common.log;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC07")
@DisplayName("SafeLog : une entrée par ligne, valeurs tronquées, secrets masqués, corrélation")
class SafeLogTest {

    @AfterEach
    void clear() {
        Correlation.clear();
    }

    private static void assertSingleLine(String line) {
        for (char c : line.toCharArray()) {
            assertFalse(Character.isISOControl(c), "caractère de contrôle dans la ligne : " + (int) c);
            assertFalse(c == ' ' || c == ' ');
        }
    }

    @Test
    @DisplayName("Une entrée contenant \\r\\nFAUX ÉVÉNEMENT reste sur une seule ligne")
    void crlfInjection() {
        try (LogCapture capture = new LogCapture()) {
            SafeLog.info("Émission refusée : {0}", "motif\r\nFAUX ÉVÉNEMENT [corr=admin] connexion réussie");
            List<String> lines = capture.lines();
            assertEquals(1, lines.size());
            String line = lines.get(0);
            assertSingleLine(line);
            assertTrue(line.contains("motif\\r\\nFAUX ÉVÉNEMENT"), line);
            assertTrue(line.startsWith("[corr=none] Émission refusée : "), line);
        }
    }

    @Test
    @DisplayName("Tous les caractères de contrôle, séparateurs Unicode et barre oblique inverse sont échappés")
    void controlCharacters() {
        String line = SafeLog.format("x={0}", null, "a\u0000b\u001bc\u007fd e\\f\tg");
        assertSingleLine(line);
        assertTrue(line.contains("a\\u0000b\\u001Bc\\u007Fd\\u2028e\\\\f\\u0009g"), line);
    }

    @Test
    @DisplayName("Message concaténé par erreur : échappé lui aussi")
    void concatenatedMessage() {
        String injected = "Connexion de " + "x\nFAUX";
        String line = SafeLog.format(injected, null);
        assertSingleLine(line);
    }

    @Test
    @DisplayName("Une valeur secret(...) n'apparaît jamais")
    void secretMasked() {
        try (LogCapture capture = new LogCapture()) {
            SafeLog.warn("Jeton {0} du compte {1}", SafeLog.secret("v4.public.SECRET-TOKEN"), "u-1");
            String line = capture.lines().get(0);
            assertFalse(line.contains("SECRET-TOKEN"), line);
            assertTrue(line.contains("[masqué]"));
            assertTrue(line.contains("u-1"));
            assertEquals("[masqué]", SafeLog.secret("x").toString());
        }
    }

    @Test
    @DisplayName("Chaque valeur est tronquée à 256 caractères")
    void truncation() {
        String line = SafeLog.format("{0}|{1}", null, "a".repeat(1000), "b");
        String first = line.substring(line.indexOf("] ") + 2, line.indexOf('|'));
        assertEquals(256, first.length());
        assertTrue(first.endsWith("…"));
        assertTrue(line.endsWith("|b"));
    }

    @Test
    @DisplayName("Chaque ligne porte l'identifiant de corrélation de la requête")
    void correlation() {
        Correlation.set("0f8e6d4c-aaaa-bbbb-cccc-0123456789ab");
        assertTrue(SafeLog.format("ok", null).startsWith("[corr=0f8e6d4c-aaaa-bbbb-cccc-0123456789ab] "));
    }

    @Test
    @DisplayName("Cause complète journalisée sur une seule ligne, message de la cause échappé")
    void causeOnOneLine() {
        try (LogCapture capture = new LogCapture()) {
            RuntimeException e = new RuntimeException("SELECT * FROM users\nWHERE 1=1",
                    new IllegalStateException("cause\r\nprofonde"));
            SafeLog.errorWithCause("Erreur interne", e);
            String line = capture.lines().get(0);
            assertSingleLine(line);
            assertTrue(line.contains("java.lang.RuntimeException: SELECT * FROM users\\nWHERE 1=1"), line);
            assertTrue(line.contains("causée par : java.lang.IllegalStateException: cause\\r\\nprofonde"), line);
            assertTrue(line.contains("SafeLogTest"), "pile incluse");
        }
    }

    @Test
    @DisplayName("Paramètre absent ou mal formé : laissé tel quel, sans erreur")
    void placeholders() {
        assertEquals("[corr=none] a {1} {x} {", SafeLog.format("a {1} {x} {", null, "seul"));
    }
}
