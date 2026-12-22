package tn.medimagetrust.api.cli;

import tn.medimagetrust.api.keys.KekStore;

import java.io.PrintWriter;
import java.io.StringWriter;

/** Pont de test : outil d'administration lancé depuis un autre package. */
public final class AdminRuns {

    private AdminRuns() {
    }

    /** Lance une commande sans phrase de passe ; échec : exception avec la sortie de l'outil. */
    public static void run(KekStore store, String... args) {
        StringWriter text = new StringWriter();
        if (ApiAdmin.run(new PrintWriter(text), prompt -> null, store, args) != ApiAdmin.DONE) {
            throw new IllegalStateException(text.toString());
        }
    }
}
