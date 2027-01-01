package tn.medimagetrust.iam.store;

import java.sql.SQLException;

/**
 * Origine technique d'une erreur, pour le journal : types d'exception, endroit du code, code SQL. Jamais les messages : ils
 * peuvent citer une valeur saisie ou une ligne de la base.
 */
public final class FailureOrigin {

    private static final int MAX_DEPTH = 6;

    private FailureOrigin() {
    }

    public static String of(Throwable failure) {
        StringBuilder out = new StringBuilder();
        Throwable t = failure;
        for (int depth = 0; t != null && depth < MAX_DEPTH; depth++, t = t.getCause()) {
            out.append(depth == 0 ? "" : " <- ").append(t.getClass().getSimpleName());
            if (t instanceof SQLException sql) {
                out.append('[').append(sql.getSQLState()).append(']');
            }
            StackTraceElement[] stack = t.getStackTrace();
            if (stack.length > 0) {
                String type = stack[0].getClassName();
                out.append('@').append(type.substring(type.lastIndexOf('.') + 1)).append(':')
                        .append(stack[0].getLineNumber());
            }
        }
        return out.toString();
    }
}
