package tn.medimagetrust.iam.mfa;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TOTP (RFC 6238).
 *
 * <p>Vecteurs officiels : RFC 6238 annexe B, téléchargée le 01/12/2026 depuis
 * {@code https://www.rfc-editor.org/rfc/rfc6238.txt} (32 174 octets, SHA-256
 * {@code 82947ed9064450850547f55959dc79d2de775f0fa33f7b3f9622fb6c93e69a7a}) : lignes « SHA1 », secret ASCII
 * {@code 12345678901234567890} (valeur publique de la RFC, pas un secret), 8 chiffres, recopiées sans
 * modification ; le code à 6 chiffres est le même calcul modulo 10^6 (RFC 4226 §5.3).</p>
 */
@Tag("SEC02")
@DisplayName("TOTP : vecteurs SHA-1 de la RFC 6238, fenêtre ±1, anti-rejeu")
class TotpTest {

    private static final byte[] RFC_SECRET = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);

    @ParameterizedTest(name = "T = {0} s → {1}")
    @CsvSource({
        "59,94287082",
        "1111111109,07081804",
        "1111111111,14050471",
        "1234567890,89005924",
        "2000000000,69279037",
        "20000000000,65353130"
    })
    void rfc6238AppendixB(long seconds, String expected) {
        long step = Totp.step(Instant.ofEpochSecond(seconds));
        assertEquals(expected, Totp.code(RFC_SECRET, step, 8, "HmacSHA1"));
        assertEquals(expected.substring(2), Totp.code(RFC_SECRET, step), "6 chiffres = 8 chiffres modulo 10^6");
    }

    @Test
    @DisplayName("Fenêtre ±1 pas acceptée, ±2 refusée")
    void window() {
        byte[] secret = Totp.newSecret(new SecureRandom());
        Instant now = Instant.parse("2026-12-01T10:00:15Z");
        long step = Totp.step(now);
        for (int d = -1; d <= 1; d++) {
            OptionalLong r = Totp.verify(secret, Totp.code(secret, step + d), now, 0);
            assertTrue(r.isPresent() && r.getAsLong() == step + d, "décalage " + d);
        }
        assertTrue(Totp.verify(secret, Totp.code(secret, step - 2), now, 0).isEmpty(), "−2 pas");
        assertTrue(Totp.verify(secret, Totp.code(secret, step + 2), now, 0).isEmpty(), "+2 pas");
    }

    @Test
    @DisplayName("Rejeu : un code d'un pas déjà accepté, ou antérieur, est refusé")
    void replay() {
        byte[] secret = Totp.newSecret(new SecureRandom());
        Instant now = Instant.parse("2026-12-01T10:00:15Z");
        long step = Totp.step(now);
        String code = Totp.code(secret, step);
        long accepted = Totp.verify(secret, code, now, 0).orElseThrow();
        assertTrue(Totp.verify(secret, code, now, accepted).isEmpty(), "même code rejoué");
        assertTrue(Totp.verify(secret, Totp.code(secret, step - 1), now, accepted).isEmpty(), "pas antérieur");
        assertTrue(Totp.verify(secret, Totp.code(secret, step + 1), now.plusSeconds(30), accepted).isPresent(),
                "pas suivant accepté");
    }

    @Test
    @DisplayName("Code mal formé (5 ou 7 chiffres, lettres, espaces) : refusé")
    void malformed() {
        byte[] secret = Totp.newSecret(new SecureRandom());
        Instant now = Instant.now();
        for (String bad : new String[] {null, "", "12345", "1234567", "12a456", " 123456", "123 456"}) {
            assertTrue(Totp.verify(secret, bad, now, 0).isEmpty(), String.valueOf(bad));
        }
        assertTrue(Totp.verify(new byte[10], "123456", now, 0).isEmpty(), "secret de mauvaise taille");
    }

    @Test
    @DisplayName("URI otpauth : base32 du secret, SHA1, 6 chiffres, 30 s ; secret de 20 octets")
    void otpauth() {
        byte[] secret = new byte[20];
        String uri = Totp.otpauthUri("MedImage-Trust", "admin-h1", secret);
        assertEquals("otpauth://totp/MedImage-Trust:admin-h1?secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                + "&issuer=MedImage-Trust&algorithm=SHA1&digits=6&period=30", uri);
        assertEquals(20, Totp.newSecret(new SecureRandom()).length);
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Base32.encode(RFC_SECRET), "RFC 4648 §10");
    }
}
