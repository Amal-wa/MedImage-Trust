package tn.medimagetrust.api.cli;

import tn.medimagetrust.api.keys.KekStore;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.UUID;

/** Pont de test : outil d'administration lancé depuis un autre package. */
public final class AdminRuns {

    private AdminRuns() {
    }

    /** Lance une commande ; une phrase de passe demandée est tirée au hasard puis perdue. Échec : exception avec la sortie de l'outil. */
    public static void run(KekStore store, String... args) {
        StringWriter text = new StringWriter();
        String phrase = UUID.randomUUID().toString();
        if (ApiAdmin.run(new PrintWriter(text), prompt -> phrase.toCharArray(), store, args) != ApiAdmin.DONE) {
            throw new IllegalStateException(text.toString());
        }
    }
}
