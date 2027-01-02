package tn.medimagetrust.api.cli;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.api.keys.KekStore;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Outil d'administration d'api : options")
class ApiAdminTest {

    private static final String TENANT = UUID.randomUUID().toString();

    private static List<String> problems(String... args) {
        List<String> all = new ArrayList<>(List.of(args));
        all.addAll(List.of("--jdbc-url", "jdbc:x", "--db-user", "u", "--db-password-file", "f"));
        return ApiAdmin.problems(all.toArray(String[]::new));
    }

    @Test
    @DisplayName("Commandes valides")
    void valid() {
        assertEquals(List.of(), problems("issuer", "--tenant", TENANT, "--label", "Établissement 1"));
        assertEquals(List.of(), problems("key-export", "--file", "x.kek"));
        assertEquals(List.of(), problems("journal-verify"));
        assertEquals(List.of(), problems("restore-tested"));
        assertEquals(List.of(), problems("second-person", "--tenant", TENANT, "--active", "on"));
        assertEquals(List.of(), problems("burned-in", "--tenant", TENANT, "--active", "on"));
        assertEquals(List.of(), problems("unmarked-copies", "--tenant", TENANT, "--accept", "off"));
        assertEquals(List.of(), problems("exchange", "--tenant", TENANT, "--to", UUID.randomUUID().toString(),
                "--flow", "recherche", "--active", "off"));
    }

    @Test
    @DisplayName("Commande, option ou valeur refusée ; option manquante, doublée ou d'une autre commande")
    void refused() {
        assertFalse(ApiAdmin.problems(new String[0]).isEmpty());
        assertFalse(problems("effacer", "--tenant", TENANT).isEmpty());
        assertFalse(problems("key-new").isEmpty());
        assertFalse(problems("journal-verify", "--tenant", TENANT).isEmpty(), "toujours toutes les chaînes");
        assertFalse(problems("key-new", "--tenant").isEmpty());
        assertFalse(problems("key-new", "--tenant", new UUID(0, 0).toString()).isEmpty(), "tenant plateforme");
        assertFalse(problems("key-new", "--tenant", TENANT.toUpperCase(java.util.Locale.ROOT) + "x").isEmpty());
        assertFalse(problems("key-new", "--tenant", TENANT, "--tenant", TENANT).isEmpty());
        assertFalse(problems("key-new", "--tenant", TENANT, "--label", "x").isEmpty());
        assertFalse(problems("policy", "--tenant", TENANT, "--degraded", "oui").isEmpty());
        assertFalse(problems("second-person", "--tenant", TENANT).isEmpty());
        assertFalse(problems("second-person", "--tenant", TENANT, "--active", "true").isEmpty());
        assertFalse(problems("unmarked-copies", "--tenant", TENANT, "--accept", "non").isEmpty());
        assertFalse(problems("unmarked-copies", "--tenant", TENANT, "--active", "on").isEmpty());
        assertFalse(problems("issuer", "--tenant", TENANT, "--label", "a\nb").isEmpty());
        assertFalse(problems("capability", "--tenant", TENANT, "--login", "compte-1", "--capability", "tout",
                "--active", "on").isEmpty());
        assertFalse(ApiAdmin.problems(new String[] {"key-new", "--tenant", TENANT}).isEmpty(), "connexion absente");
    }

    @Test
    @DisplayName("Aide : toutes les commandes ; usage : code 2, aucune connexion")
    void helpAndUsage() {
        StringWriter text = new StringWriter();
        assertEquals(ApiAdmin.DONE, ApiAdmin.run(new PrintWriter(text), p -> null, new KekStore(),
                new String[] {"--help"}));
        for (ApiAdmin.Command c : ApiAdmin.Command.values()) {
            assertTrue(text.toString().contains(c.word));
        }
        assertEquals(ApiAdmin.USAGE, ApiAdmin.run(new PrintWriter(text), p -> null, new KekStore(),
                new String[] {"key-new"}));
    }
}
