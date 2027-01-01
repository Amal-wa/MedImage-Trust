package tn.medimagetrust.common.log;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Le modèle CodeQL du dépôt ({@code .github/codeql/extensions/medimage-java-models/models/safelog.model.yml}) déclare
 * {@code SafeLog.escape(String)} et {@code SafeLog.value(Object)} comme barrières {@code log-injection}. Si une de ces
 * méthodes est renommée ou change de signature, le modèle ne s'appliquerait plus sans bruit : ce test échoue alors.
 * Il vérifie aussi que ces méthodes neutralisent bien CR, LF et les contrôles bidirectionnels.
 */
@DisplayName("Modèle CodeQL de SafeLog : barrières alignées sur le code et réellement neutralisantes")
class SafeLogCodeQlModelTest {

    private static final Path MODEL = Path.of("..", "..", ".github", "codeql", "extensions", "medimage-java-models",
            "models", "safelog.model.yml");
    private static final Pattern ROW = Pattern.compile(
            "- \\[\"([^\"]+)\", \"([^\"]+)\", false, \"([^\"]+)\", \"\\(([^\"]*)\\)\", \"\", \"ReturnValue\", "
                    + "\"log-injection\", \"manual\"]");

    @Test
    @DisplayName("Chaque ligne barrierModel désigne une méthode statique existante de SafeLog qui rend une String")
    void modelRowsMatchExistingMethods() throws IOException, ReflectiveOperationException {
        String yaml = Files.readString(MODEL, StandardCharsets.UTF_8);
        assertTrue(yaml.contains("extensible: barrierModel"), "barrierModel attendu");
        Matcher m = ROW.matcher(yaml);
        List<String> seen = new java.util.ArrayList<>();
        while (m.find()) {
            Class<?> type = Class.forName(m.group(1) + "." + m.group(2));
            Class<?> param = switch (m.group(4)) {
                case "String" -> String.class;
                case "Object" -> Object.class;
                default -> throw new AssertionError("type de paramètre non pris en charge : " + m.group(4));
            };
            Method method = type.getDeclaredMethod(m.group(3), param);
            assertTrue(Modifier.isStatic(method.getModifiers()), method.toString());
            assertEquals(String.class, method.getReturnType(), method.toString());
            seen.add(m.group(3));
        }
        assertEquals(List.of("escape", "value"), seen, "lignes du modèle");
    }

    @Test
    @DisplayName("Les deux barrières rendent une valeur sans CR, LF ni contrôle bidirectionnel brut")
    void barriersNeutralize() {
        String hostile = "a\r\nb\u0085c\u2028d\u202Ee\u2066f\u061Cg";
        for (String out : new String[] {SafeLog.escape(hostile), SafeLog.value(hostile)}) {
            for (char c : "\r\n\u0085\u2028\u202E\u2066\u061C".toCharArray()) {
                assertTrue(out.indexOf(c) < 0, String.format("U+%04X brut dans %s", (int) c, out));
            }
            assertTrue(out.startsWith("a\\r\\nb\\u0085c\\u2028d\\u202Ee\\u2066f\\u061Cg"), out);
        }
    }
}
