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
    @DisplayName("Cookie : HttpOnly, Secure, SameSite=Strict, Path=/")
    void cookieAttributes() {
        NewCookie c = FingerprintCookie.cookie("valeur");
        assertEquals("__Secure-Fgp", c.getName());
        assertEquals("valeur", c.getValue());
        assertTrue(c.isHttpOnly());
        assertTrue(c.isSecure());
        assertEquals(NewCookie.SameSite.STRICT, c.getSameSite());
        assertEquals("/", c.getPath());
    }
}
