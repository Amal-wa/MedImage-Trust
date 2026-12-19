package tn.medimagetrust.iam.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Origines permises par iam ({@code medimage.iam.allowed-origins}) dans les propriétés réellement déployées
 * ({@code scripts/wildfly/dev.properties} et {@code prod.properties}) : l'origine de la PWA {@code https://www.<domaine>}
 * seulement, comme le CORS de {@code cors.cli}. {@code https://admin.<domaine>} est refusée par le contrôle d'origine
 * (rafraîchissement, révocation, déconnexion) ; elle sera ajoutée avec l'interface d'administration.
 */
@DisplayName("Origines permises par iam : https://www.<domaine> seulement (dev et prod)")
class AllowedOriginsTest {

    private static final Path WILDFLY = Path.of("..", "..", "scripts", "wildfly");

    /** Propriétés de l'environnement, @MIT_DOMAIN@ remplacé comme le fait install-wildfly.sh. */
    private static Properties properties(String env, String domain) throws IOException {
        String text = Files.readString(WILDFLY.resolve(env + ".properties"), StandardCharsets.UTF_8)
                .replace("@MIT_DOMAIN@", domain);
        Properties p = new Properties();
        try (Reader r = new java.io.StringReader(text)) {
            p.load(r);
        }
        return p;
    }

    private static void assertWwwOnly(String env, String domain) throws IOException {
        Properties p = properties(env, domain);
        String www = "https://www." + domain;
        assertEquals(www, p.getProperty(OAuthSettings.ALLOWED_ORIGINS), env + " : valeur exacte");
        OAuthSettings s = OAuthSettings.load(p::getProperty).orElseThrow(() -> new AssertionError(env + " : réglages"));
        assertEquals(Set.of(www), s.allowedOrigins(), env);
        assertTrue(HttpSupport.originAllowed(TestSupport.headers("Origin", www), s), env + " : www permise");
        for (String other : new String[] {"https://admin." + domain, "https://" + domain, "https://api." + domain,
            "https://iam." + domain, "http://www." + domain, "https://www." + domain + ".evil.example"}) {
            assertFalse(HttpSupport.originAllowed(TestSupport.headers("Origin", other), s), env + " : " + other);
        }
    }

    @Test
    @DisplayName("dev.properties : https://www.medimage.localhost seulement ; admin refusée")
    void dev() throws IOException {
        assertWwwOnly("dev", "medimage.localhost");
    }

    @Test
    @DisplayName("prod.properties (MIT_DOMAIN remplacé) : https://www.<domaine> seulement ; admin refusée")
    void prod() throws IOException {
        assertWwwOnly("prod", "medimage-exemple.test");
    }

    @Test
    @DisplayName("iam-properties.cli remplace la valeur d'une propriété déjà présente (serveur installé avant)")
    void cliUpdatesExistingValue() throws IOException {
        String cli = Files.readString(WILDFLY.resolve("iam-properties.cli"), StandardCharsets.UTF_8);
        assertTrue(cli.contains("/system-property=medimage.iam.allowed-origins:write-attribute(name=value,"
                + "value=$originsQuoted)"), "write-attribute attendu");
    }
}
