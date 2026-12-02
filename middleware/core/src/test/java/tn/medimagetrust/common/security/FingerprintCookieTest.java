package tn.medimagetrust.common.security;

import jakarta.ws.rs.core.NewCookie;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.token.Base64Url;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("Empreinte anti-vol __Secure-Fgp")
class FingerprintCookieTest {

    @Test
    @DisplayName("32 octets aléatoires, fph = SHA-256 en base64url, comparaison exacte")
    void generateAndMatch() {
        FingerprintCookie.Fingerprint f = FingerprintCookie.generate();
        assertEquals(32, Base64Url.decode(f.cookieValue()).length);
        assertEquals(32, Base64Url.decode(f.hash()).length);
        assertTrue(FingerprintCookie.matches(f.cookieValue(), f.hash()));
        assertFalse(FingerprintCookie.matches(FingerprintCookie.generate().cookieValue(), f.hash()));
        assertFalse(FingerprintCookie.matches(null, f.hash()));
        assertFalse(FingerprintCookie.matches(f.cookieValue(), null));
        assertFalse(FingerprintCookie.matches(f.cookieValue(), "pas=du+base64"));
        assertNotEquals(f.cookieValue(), FingerprintCookie.generate().cookieValue());
        assertFalse(f.toString().contains(f.cookieValue()), "toString ne révèle pas la valeur du cookie");
    }

    @Test
    @DisplayName("Cookie : HttpOnly, Secure, SameSite=Strict, Path=/, Domain=<domaine> (atteint api depuis iam)")
    void cookieAttributes() {
        NewCookie c = FingerprintCookie.cookie("valeur", "medimage.test");
        assertEquals("__Secure-Fgp", c.getName());
        assertEquals("valeur", c.getValue());
        assertTrue(c.isHttpOnly());
        assertTrue(c.isSecure());
        assertEquals(NewCookie.SameSite.STRICT, c.getSameSite());
        assertEquals("/", c.getPath());
        assertEquals("medimage.test", c.getDomain());
    }

    @Test
    @DisplayName("Effacement : mêmes attributs, même Domain, Max-Age=0")
    void clearedCookie() {
        NewCookie c = FingerprintCookie.cleared("medimage.test");
        assertEquals("__Secure-Fgp", c.getName());
        assertEquals("", c.getValue());
        assertEquals(0, c.getMaxAge());
        assertEquals("medimage.test", c.getDomain());
        assertTrue(c.isHttpOnly() && c.isSecure());
        assertEquals(NewCookie.SameSite.STRICT, c.getSameSite());
        assertEquals("/", c.getPath());
    }

    @Test
    @DisplayName("Domaine absent ou mal formé : refus (jamais de cookie sans Domain ni pour un autre site)")
    void invalidDomainRefused() {
        for (String bad : new String[] {null, "", " ", ".medimage.test", "medimage", "MEDIMAGE.TEST", "medimage.test.",
                "medi mage.test", "medimage.test;secure", "-x.medimage.test", "medimage..test"}) {
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> FingerprintCookie.cookie("valeur", bad), String.valueOf(bad));
            assertFalse(FingerprintCookie.isValidDomain(bad), String.valueOf(bad));
        }
        assertTrue(FingerprintCookie.isValidDomain("medimage-trust.dev"));
        assertTrue(FingerprintCookie.isValidDomain("medimage.localhost"));
    }
}
