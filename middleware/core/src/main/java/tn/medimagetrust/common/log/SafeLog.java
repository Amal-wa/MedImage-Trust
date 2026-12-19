package tn.medimagetrust.common.log;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * Seule porte d'écriture des journaux de l'application (règle ArchUnit 13). Elle s'appuie sur {@link System.Logger},
 * que WildFly redirige vers son gestionnaire de journaux.
 *
 * <ul>
 *   <li>Message <b>constant</b> avec paramètres numérotés : {@code SafeLog.info("Émission refusée : {0}", motif)}.
 *       On ne concatène jamais une valeur dans le message ; si cela arrive quand même, le message est échappé comme
 *       une valeur (une ligne ne peut pas être forgée).</li>
 *   <li>Chaque valeur est <b>tronquée à 256 caractères</b>, puis CR, LF, tout caractère de contrôle (C0, DEL et C1,
 *       dont U+0085 et l'ESC qui ouvre les séquences ANSI), les séparateurs de ligne Unicode, les contrôles
 *       bidirectionnels et la barre oblique inverse sont <b>échappés</b> ({@code \r}, {@code \n}, barre oblique
 *       inverse et {@code u} suivis de quatre chiffres hexadécimaux, {@code \\}) : une entrée tient toujours sur une
 *       seule ligne (anti-injection CRLF, OWASP A09). La ligne entière est limitée à {@value #MAX_LINE_LENGTH}
 *       caractères.</li>
 *   <li>Une valeur passée par {@link #secret(Object)} est affichée {@code [masqué]} ; sa valeur n'est jamais lue.</li>
 *   <li>Chaque ligne commence par {@code [corr=<identifiant de corrélation>]}.</li>
 * </ul>
 */
public final class SafeLog {

    /** Nom du journal. */
    public static final String LOGGER_NAME = "tn.medimagetrust";

    /** Longueur maximale d'une valeur, avant échappement. */
    public static final int MAX_VALUE_LENGTH = 256;

    /** Longueur maximale d'une ligne complète (message, valeurs échappées et cause), « … » final compris. */
    public static final int MAX_LINE_LENGTH = 16 * 1024;

    /** Texte affiché à la place d'un secret. */
    public static final String MASK = "[masqué]";

    private static final System.Logger LOGGER = System.getLogger(LOGGER_NAME);
    private static final int MAX_CAUSES = 16;

    private SafeLog() {
    }

    /** Valeur à ne jamais écrire : affichée {@value #MASK}. */
    public static Secret secret(Object value) {
        return new Secret(value);
    }

    /** Enveloppe d'une valeur secrète ; {@code toString()} ne révèle rien. */
    public static final class Secret {
        @SuppressWarnings("unused")
        private final Object value;

        private Secret(Object value) {
            this.value = value;
        }

        @Override
        public String toString() {
            return MASK;
        }
    }

    public static void debug(String message, Object... args) {
        log(System.Logger.Level.DEBUG, message, null, args);
    }

    public static void info(String message, Object... args) {
        log(System.Logger.Level.INFO, message, null, args);
    }

    public static void warn(String message, Object... args) {
        log(System.Logger.Level.WARNING, message, null, args);
    }

    public static void error(String message, Object... args) {
        log(System.Logger.Level.ERROR, message, null, args);
    }

    /**
     * Erreur avec sa cause complète (chaîne des causes et piles), rendue sur une seule ligne et échappée. La cause
     * n'est écrite que dans le journal, jamais dans une réponse.
     */
    public static void errorWithCause(String message, Throwable cause, Object... args) {
        log(System.Logger.Level.ERROR, message, cause, args);
    }

    private static void log(System.Logger.Level level, String message, Throwable cause, Object... args) {
        if (!LOGGER.isLoggable(level)) {
            return;
        }
        LOGGER.log(level, format(message, cause, args));
    }

    /**
     * Ligne finale, sur une seule ligne. Visible du package pour les tests. Tout ce qui vient d'une donnée passe par
     * {@link #escape(String)} (directement ou par {@link #value(Object)}) avant d'être ajouté : l'identifiant de
     * corrélation (déjà validé par {@link Correlation}, échappé quand même), chaque morceau littéral du message et
     * chaque valeur. Ce neutraliseur est déclaré à CodeQL comme barrière {@code log-injection}
     * ({@code .github/codeql/extensions/medimage-java-models}).
     */
    static String format(String message, Throwable cause, Object... args) {
        StringBuilder out = new StringBuilder(128);
        out.append("[corr=").append(escape(truncate(Correlation.current()))).append("] ");
        String template = message == null ? "" : message;
        int literalStart = 0;
        int i = 0;
        while (i < template.length()) {
            if (template.charAt(i) == '{') {
                int close = template.indexOf('}', i + 1);
                if (close > i + 1 && close - i <= 4 && isDigits(template, i + 1, close)) {
                    out.append(escape(template.substring(literalStart, i)));
                    int index = Integer.parseInt(template, i + 1, close, 10);
                    out.append(args != null && index < args.length ? value(args[index]) : "{" + index + "}");
                    i = close + 1;
                    literalStart = i;
                    continue;
                }
            }
            i++;
        }
        out.append(escape(template.substring(literalStart)));
        if (cause != null) {
            out.append(" | cause : ").append(renderCause(cause));
        }
        if (out.length() > MAX_LINE_LENGTH) {
            int end = MAX_LINE_LENGTH - 1;
            if (Character.isHighSurrogate(out.charAt(end - 1))) {
                end--;
            }
            out.setLength(end);
            out.append('…');
        }
        return out.toString();
    }

    /** Valeur tronquée puis échappée ; un secret n'est jamais lu. */
    static String value(Object arg) {
        if (arg instanceof Secret) {
            return MASK;
        }
        return escape(truncate(String.valueOf(arg)));
    }

    /** Échappe CR, LF, contrôles, séparateurs de ligne Unicode, contrôles bidirectionnels et barre oblique inverse. */
    static String escape(String text) {
        StringBuilder out = new StringBuilder(text.length() + 8);
        for (int i = 0; i < text.length(); i++) {
            escapeChar(out, text.charAt(i));
        }
        return out.toString();
    }

    private static void escapeChar(StringBuilder out, char c) {
        switch (c) {
            case '\r' -> out.append("\\r");
            case '\n' -> out.append("\\n");
            case '\\' -> out.append("\\\\");
            default -> {
                if (mustEscape(c)) {
                    out.append(String.format("\\u%04X", (int) c));
                } else {
                    out.append(c);
                }
            }
        }
    }

    /**
     * Caractère à échapper : tout contrôle ISO (C0, DEL et C1, donc CR, LF, U+0085 et l'ESC qui ouvre les séquences
     * ANSI), séparateurs de ligne et de paragraphe Unicode (U+2028, U+2029) et contrôles bidirectionnels (U+061C,
     * U+200E, U+200F, U+202A à U+202E, U+2066 à U+2069), qui réordonnent l'affichage d'une ligne (CVE-2021-42574).
     */
    static boolean mustEscape(char c) {
        return Character.isISOControl(c) || c == 0x2028 || c == 0x2029 || c == 0x061C || c == 0x200E || c == 0x200F
                || (c >= 0x202A && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069);
    }

    /** Coupe à 256 caractères (dont « … » final), sans couper une paire de substitution. */
    static String truncate(String text) {
        if (text.length() <= MAX_VALUE_LENGTH) {
            return text;
        }
        int end = MAX_VALUE_LENGTH - 1;
        if (Character.isHighSurrogate(text.charAt(end - 1))) {
            end--;
        }
        return text.substring(0, end) + "…";
    }

    private static boolean isDigits(String s, int from, int to) {
        for (int i = from; i < to; i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    private static String renderCause(Throwable cause) {
        StringBuilder out = new StringBuilder(512);
        Set<Throwable> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        Throwable t = cause;
        int depth = 0;
        while (t != null && depth < MAX_CAUSES && seen.add(t)) {
            if (depth > 0) {
                out.append(" | causée par : ");
            }
            out.append(t.getClass().getName());
            if (t.getMessage() != null) {
                out.append(": ").append(value(t.getMessage()));
            }
            for (StackTraceElement frame : t.getStackTrace()) {
                out.append(" < ").append(escape(frame.toString()));
            }
            t = t.getCause();
            depth++;
        }
        return out.toString();
    }
}
