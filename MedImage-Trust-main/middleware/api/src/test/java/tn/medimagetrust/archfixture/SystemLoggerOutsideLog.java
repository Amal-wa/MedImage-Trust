package tn.medimagetrust.archfixture;

/** Fixture du test d'architecture : System.getLogger hors de common.log (doit violer la règle 13). */
public final class SystemLoggerOutsideLog {
    private SystemLoggerOutsideLog() {}

    static Object logger() {
        return System.getLogger("contournement");
    }
}
