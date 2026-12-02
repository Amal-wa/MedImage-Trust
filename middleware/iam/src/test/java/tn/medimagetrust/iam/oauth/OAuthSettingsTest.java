package tn.medimagetrust.iam.oauth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Réglages d'iam sur deux hôtes distincts (dossier v2.6, §7.1) : émetteur {@code https://iam.<domaine>}, domaine du
 * cookie d'empreinte obligatoire, et émetteur, {@code redirect_uri} et origines tous dans ce domaine (échec fermé).
 */
@DisplayName("OAuthSettings : émetteur iam.<domaine>, domaine du cookie obligatoire et cohérent")
class OAuthSettingsTest {

    private static Map<String, String> valid() {
        Map<String, String> p = new HashMap<>();
        p.put(OAuthSettings.ISSUER, "https://iam.medimage.test");
        p.put(OAuthSettings.COOKIE_DOMAIN, "medimage.test");
        p.put(OAuthSettings.CLIENT_ID, "medimage-pwa");
        p.put(OAuthSettings.REDIRECT_URIS, "https://www.medimage.test/connexion/retour");
        p.put(OAuthSettings.ALLOWED_ORIGINS, "https://www.medimage.test,https://admin.medimage.test");
        return p;
    }

    private static Optional<OAuthSettings> load(Map<String, String> p) {
        return OAuthSettings.load(p::get);
    }

    @Test
    @DisplayName("Configuration de prod type : chargée, domaine du cookie conservé")
    void validConfiguration() {
        OAuthSettings s = load(valid()).orElseThrow();
        assertEquals("https://iam.medimage.test", s.issuer());
        assertEquals("medimage.test", s.cookieDomain());
        assertEquals(java.util.List.of("medimage-api", OAuthSettings.IAM_AUDIENCE), s.audiences());
    }

    @Test
    @DisplayName("Domaine du cookie absent ou mal formé : toute opération OAuth refusée")
    void cookieDomainRequired() {
        for (String bad : new String[] {null, "", ".medimage.test", "medimage", "MEDIMAGE.TEST", "medimage.test;x"}) {
            Map<String, String> p = valid();
            p.put(OAuthSettings.COOKIE_DOMAIN, bad);
            assertTrue(load(p).isEmpty(), String.valueOf(bad));
        }
    }

    @Test
    @DisplayName("Émetteur, redirect_uri ou origine hors du domaine du cookie : refus")
    void everythingWithinCookieDomain() {
        String[][] cases = {
            {OAuthSettings.ISSUER, "https://iam.autre.test"},
            // Suffixe sans point : evilmedimage.test n'est pas un sous-domaine de medimage.test.
            {OAuthSettings.ISSUER, "https://iam.evilmedimage.test"},
            {OAuthSettings.REDIRECT_URIS, "https://www.autre.test/connexion/retour"},
            {OAuthSettings.ALLOWED_ORIGINS, "https://www.medimage.test,https://admin.autre.test"},
        };
        for (String[] c : cases) {
            Map<String, String> p = valid();
            p.put(c[0], c[1]);
            assertTrue(load(p).isEmpty(), c[0] + " = " + c[1]);
        }
    }

    @Test
    @DisplayName("Le domaine nu lui-même est accepté (hôte égal au domaine du cookie)")
    void bareDomainAccepted() {
        Map<String, String> p = valid();
        p.put(OAuthSettings.ALLOWED_ORIGINS, "https://medimage.test");
        assertTrue(load(p).isPresent());
    }
}
