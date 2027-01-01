package tn.medimagetrust.archfixture;

import java.util.logging.Logger;

/** Fixture du test d'architecture : java.util.logging hors de common.log (doit violer la règle 13). */
public final class JulOutsideLog {
    private JulOutsideLog() {}

    static void log(String message) {
        Logger.getLogger("contournement").info(message);
    }
}
