package tn.medimagetrust.common.log;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.stream.Stream;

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
    @DisplayName("Neutraliseur déclaré à CodeQL : CR, LF et les onze contrôles bidirectionnels, dans une valeur et dans "
            + "le message, sont échappés dans la ligne réellement écrite (une seule ligne, aucun caractère brut)")
    void crLfAndBidiNeutralizedInWrittenLine() {
        String bidi = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";
        String hostile = "a\rb\nc" + bidi + "d";
        try (LogCapture capture = new LogCapture()) {
            Correlation.set("corr-test-0001");
            try {
                SafeLog.warn("refus\r\n" + bidi + " : {0}", hostile);
            } finally {
                Correlation.clear();
            }
            List<String> lines = capture.lines();
            assertEquals(1, lines.size(), "une seule entrée");
            String line = lines.get(0);
            assertSingleLine(line);
            for (char c : ("\r\n" + bidi).toCharArray()) {
                assertFalse(line.indexOf(c) >= 0, String.format("U+%04X écrit tel quel : %s", (int) c, line));
            }
            assertTrue(line.startsWith("[corr=corr-test-0001] refus\\r\\n\\u061C\\u200E"), line);
            assertTrue(line.contains("a\\rb\\nc\\u061C\\u200E\\u200F\\u202A\\u202B\\u202C\\u202D\\u202E\\u2066"
                    + "\\u2067\\u2068\\u2069d"), line);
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

    /** Caractères dangereux et leur forme échappée attendue : ils couperaient ou réordonneraient une ligne du journal. */
    static Stream<Arguments> dangerousCharacters() {
        return Stream.of(
                Arguments.of(0x000D, "\\r", "CR"),
                Arguments.of(0x000A, "\\n", "LF"),
                Arguments.of(0x0085, "\\u0085", "NEL (C1)"),
                Arguments.of(0x2028, "\\u2028", "séparateur de ligne"),
                Arguments.of(0x2029, "\\u2029", "séparateur de paragraphe"),
                Arguments.of(0x0000, "\\u0000", "NUL"),
                Arguments.of(0x0009, "\\u0009", "tabulation"),
                Arguments.of(0x000B, "\\u000B", "tabulation verticale"),
                Arguments.of(0x000C, "\\u000C", "saut de page"),
                Arguments.of(0x0008, "\\u0008", "retour arrière"),
                Arguments.of(0x0007, "\\u0007", "BEL (fin de séquence OSC)"),
                Arguments.of(0x001B, "\\u001B", "ESC (séquences ANSI)"),
                Arguments.of(0x007F, "\\u007F", "DEL"),
                Arguments.of(0x009B, "\\u009B", "CSI sur un octet (C1)"),
                Arguments.of(0x061C, "\\u061C", "marque de lettre arabe"),
                Arguments.of(0x200E, "\\u200E", "marque gauche-droite"),
                Arguments.of(0x200F, "\\u200F", "marque droite-gauche"),
                Arguments.of(0x202A, "\\u202A", "LRE"),
                Arguments.of(0x202B, "\\u202B", "RLE"),
                Arguments.of(0x202C, "\\u202C", "PDF"),
                Arguments.of(0x202D, "\\u202D", "LRO"),
                Arguments.of(0x202E, "\\u202E", "RLO (inversion d'affichage)"),
                Arguments.of(0x2066, "\\u2066", "LRI"),
                Arguments.of(0x2067, "\\u2067", "RLI"),
                Arguments.of(0x2068, "\\u2068", "FSI"),
                Arguments.of(0x2069, "\\u2069", "PDI"));
    }

    @ParameterizedTest(name = "U+{0} ({2}) : échappé dans une valeur, dans le message et dans une cause")
    @MethodSource("dangerousCharacters")
    @DisplayName("Chaque caractère dangereux est échappé, jamais écrit tel quel")
    void eachDangerousCharacterIsEscaped(int code, String escaped, String name) {
        char c = (char) code;
        String inValue = SafeLog.format("x={0}", null, "a" + c + "b");
        String inMessage = SafeLog.format("m" + c + "n", null);
        String inCause = SafeLog.format("e", new IllegalStateException("p" + c + "q"));
        for (String line : new String[] {inValue, inMessage, inCause}) {
            assertSingleLine(line);
            assertFalse(line.indexOf(c) >= 0, name + " écrit tel quel : " + line);
            assertFalse(line.contains("‮") || line.contains("⁦"), name);
        }
        assertTrue(inValue.contains("a" + escaped + "b"), inValue);
        assertTrue(inMessage.contains("m" + escaped + "n"), inMessage);
        assertTrue(inCause.contains("p" + escaped + "q"), inCause);
    }

    @Test
    @DisplayName("Séquences ANSI (couleur, effacement, titre OSC) : ESC et BEL échappés, la séquence est inerte")
    void ansiSequencesAreInert() {
        String line = SafeLog.format("x={0}", null, "\u001B[31mROUGE\u001B[0m\u001B[2K\u001B]0;titre\u0007\u009B1A");
        assertSingleLine(line);
        assertTrue(line.contains("\\u001B[31mROUGE\\u001B[0m\\u001B[2K\\u001B]0;titre\\u0007\\u009B1A"), line);
    }

    @Test
    @DisplayName("Ligne entière limitée : 100 valeurs de 1 000 caractères, chaîne de 16 causes")
    void wholeLineIsBounded() {
        Object[] args = new Object[100];
        StringBuilder template = new StringBuilder();
        for (int i = 0; i < args.length; i++) {
            args[i] = "\n".repeat(1000); // chaque \n devient deux caractères après échappement
            template.append('{').append(i).append('}');
        }
        String line = SafeLog.format(template.toString(), null, args);
        assertSingleLine(line);
        assertEquals(SafeLog.MAX_LINE_LENGTH, line.length());
        assertTrue(line.endsWith("…"));

        RuntimeException cause = new RuntimeException("x".repeat(1000));
        for (int i = 0; i < 40; i++) {
            cause = new RuntimeException("y".repeat(1000), cause);
        }
        String withCause = SafeLog.format("Erreur", cause);
        assertSingleLine(withCause);
        assertTrue(withCause.length() <= SafeLog.MAX_LINE_LENGTH, "longueur : " + withCause.length());
    }

    @Test
    @DisplayName("Coupe de la ligne : jamais au milieu d'une paire de substitution")
    void lineCutKeepsSurrogatePairs() {
        String emoji = "😀";
        Object[] args = new Object[80];
        StringBuilder template = new StringBuilder();
        for (int i = 0; i < args.length; i++) {
            // 254 caractères par valeur, préfixe de 12 : le caractère 16 382 est une moitié haute (cas limite).
            args[i] = emoji.repeat(127);
            template.append('{').append(i).append('}');
        }
        String line = SafeLog.format(template.toString(), null, args);
        assertEquals(SafeLog.MAX_LINE_LENGTH - 1, line.length(), "coupe reculée d'un caractère");
        char beforeEllipsis = line.charAt(line.length() - 2);
        assertFalse(Character.isHighSurrogate(beforeEllipsis), "paire de substitution coupée");
    }
}
