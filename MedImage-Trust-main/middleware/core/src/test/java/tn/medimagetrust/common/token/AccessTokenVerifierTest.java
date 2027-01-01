package tn.medimagetrust.common.token;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.testsupport.InMemoryRevocationList;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.util.List;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("Vérification des jetons d'accès : kid, signature, iss, aud, dates, durée de vie, révocation")
class AccessTokenVerifierTest {

    private final TestTokens tokens = new TestTokens();
    private final InMemoryRevocationList revocations = new InMemoryRevocationList();
    private final Clock clock = Clock.fixed(TestTokens.NOW, ZoneOffset.UTC);
    private final AccessTokenVerifier verifier = new AccessTokenVerifier(TestTokens.ISSUER, TestTokens.AUDIENCE,
            tokens::lookup, revocations::isRevoked, clock);

    private void assertRejected(String token) {
        assertRejected(verifier, token);
    }

    private static void assertRejected(AccessTokenVerifier v, String token) {
        InvalidTokenException e = assertThrows(InvalidTokenException.class, () -> v.verify(token));
        assertEquals(InvalidTokenException.MESSAGE, e.getMessage(), "même message quelle que soit la cause");
        assertNull(e.getCause());
    }

    @Test
    @DisplayName("Jeton valide : revendications rendues")
    void valid() {
        TestTokens.Claims c = TestTokens.claims();
        c.fph = "abc";
        AccessTokenClaims claims = verifier.verify(tokens.sign(c));
        assertEquals("u-7f3a9c", claims.sub());
        assertEquals(List.of("clinicien"), claims.roles());
        assertEquals("H1", claims.etab());
        assertEquals(List.of("pwd", "otp"), claims.amr());
        assertEquals(TestTokens.NOW.minusSeconds(60), claims.authTime());
        assertEquals("abc", claims.fph());
    }

    @Test
    @DisplayName("Octet modifié dans le message, le pied ou la signature : refus")
    void tampered() {
        String t = tokens.sign(TestTokens.claims());
        String[] parts = t.substring(PasetoV4Public.HEADER.length()).split("\\.");
        for (int index = 0; index < 2; index++) {
            for (int offset : new int[] {0, -1}) {
                String[] copy = parts.clone();
                byte[] bytes = Base64Url.decode(copy[index]);
                bytes[offset < 0 ? bytes.length - 1 : 0] ^= 0x04;
                copy[index] = Base64Url.encode(bytes);
                assertRejected(PasetoV4Public.HEADER + String.join(".", copy));
            }
        }
    }

    @Test
    @DisplayName("En-tête v4.local. : refus")
    void localHeader() {
        String t = tokens.sign(TestTokens.claims());
        assertRejected("v4.local." + t.substring(PasetoV4Public.HEADER.length()));
    }

    @Test
    @DisplayName("kid inconnu (signé par une autre clé, avec son propre kid) : refus")
    void unknownKid() {
        TestTokens other = new TestTokens();
        assertRejected(other.sign(TestTokens.claims()));
    }

    @Test
    @DisplayName("kid connu mais jeton signé par une autre clé : refus (le kid ne choisit qu'une clé connue)")
    void knownKidOtherKey() {
        TestTokens other = new TestTokens();
        String forged = PasetoV4Public.sign(TestTokens.claims().build().toJson(), new Footer(tokens.paserkId).toBytes(),
                AccessTokenVerifier.IMPLICIT_ASSERTION, other.keys.getPrivate());
        assertRejected(forged);
    }

    @Test
    @DisplayName("Pied qui n'est pas du JSON, pied sans kid, pied avec clé en plus, pas de pied : refus")
    void badFooters() {
        TestTokens.Claims c = TestTokens.claims();
        assertRejected(tokens.signWithFooter(c, "arbitrary-string-that-isn't-json".getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.signWithFooter(c, "{}".getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.signWithFooter(c, ("{\"kid\":\"" + tokens.paserkId + "\",\"wpk\":\"x\"}")
                .getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.signWithFooter(c, ("{\"kid\":\"" + tokens.paserkId + "\",\"kid\":\"" + tokens.paserkId + "\"}")
                .getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.signWithFooter(c, null));
    }

    @Test
    @DisplayName("Jeton expiré (au-delà des 30 s de tolérance) : refus ; dans la tolérance : accepté")
    void expired() {
        TestTokens.Claims c = TestTokens.claims();
        c.iat = TestTokens.NOW.minus(Duration.ofMinutes(5)).minusSeconds(31);
        c.exp = TestTokens.NOW.minusSeconds(31);
        assertRejected(tokens.sign(c));
        c.iat = TestTokens.NOW.minus(Duration.ofMinutes(5)).minusSeconds(29);
        c.exp = TestTokens.NOW.minusSeconds(29);
        verifier.verify(tokens.sign(c));
    }

    @Test
    @DisplayName("nbf plus de 30 s dans le futur : refus")
    void notYetValid() {
        TestTokens.Claims c = TestTokens.claims();
        c.nbf = TestTokens.NOW.plusSeconds(31);
        assertRejected(tokens.sign(c));
        c.nbf = TestTokens.NOW.plusSeconds(29);
        verifier.verify(tokens.sign(c));
    }

    @Test
    @DisplayName("aud étranger : refus ; aud en tableau contenant l'audience : accepté")
    void foreignAudience() {
        TestTokens.Claims c = TestTokens.claims();
        c.aud = List.of("medimage-iam");
        assertRejected(tokens.sign(c));
        c.aud = List.of("medimage-iam", TestTokens.AUDIENCE);
        verifier.verify(tokens.sign(c));
    }

    @Test
    @DisplayName("iss différent : refus")
    void foreignIssuer() {
        TestTokens.Claims c = TestTokens.claims();
        c.iss = "https://autre.test/iam";
        assertRejected(tokens.sign(c));
    }

    @Test
    @DisplayName("Durée de vie de plus de 5 min : refus ; exactement 5 min : accepté")
    void lifetime() {
        TestTokens.Claims c = TestTokens.claims();
        c.exp = c.iat.plus(Duration.ofMinutes(5)).plusSeconds(1);
        assertRejected(tokens.sign(c));
        c.exp = c.iat.plus(Duration.ofMinutes(5));
        verifier.verify(tokens.sign(c));
        c.iat = c.exp.plusSeconds(1);
        assertRejected(tokens.sign(c));
    }

    @Test
    @DisplayName("jti révoqué : refus ; jti absent : refus")
    void revoked() {
        TestTokens.Claims c = TestTokens.claims();
        String t = tokens.sign(c);
        verifier.verify(t);
        revocations.revoke(c.jti, c.exp);
        assertRejected(t);
        String noJti = tokens.sign(("{\"iss\":\"" + TestTokens.ISSUER + "\",\"sub\":\"u-1\",\"aud\":\"medimage-api\","
                + "\"iat\":\"2026-11-30T09:59:00Z\",\"exp\":\"2026-11-30T10:03:00Z\"}").getBytes(StandardCharsets.UTF_8));
        assertRejected(noJti);
    }

    @Test
    @DisplayName("Erreur de la recherche de clé ou de la liste de révocation : refus (échec fermé)")
    void internalErrors() {
        Function<String, java.util.Optional<java.security.PublicKey>> boomKeys = k -> {
            throw new IllegalStateException("panne");
        };
        Predicate<String> boomRevocation = j -> {
            throw new IllegalStateException("base indisponible");
        };
        String t = tokens.sign(TestTokens.claims());
        assertRejected(new AccessTokenVerifier(TestTokens.ISSUER, TestTokens.AUDIENCE, boomKeys,
                revocations::isRevoked, clock), t);
        assertRejected(new AccessTokenVerifier(TestTokens.ISSUER, TestTokens.AUDIENCE, tokens::lookup,
                boomRevocation, clock), t);
        assertRejected(new AccessTokenVerifier(TestTokens.ISSUER, TestTokens.AUDIENCE, k -> null,
                revocations::isRevoked, clock), t);
    }

    @Test
    @DisplayName("Message invalide : clé en double, sub en adresse électronique, date sans fuseau, type inattendu")
    void invalidClaims() {
        String base = "\"iss\":\"" + TestTokens.ISSUER + "\",\"aud\":\"medimage-api\",\"jti\":\"j\","
                + "\"tid\":\"" + TestTokens.TENANT + "\","
                + "\"iat\":\"2026-11-30T09:59:00Z\",\"exp\":\"2026-11-30T10:03:00Z\"";
        assertRejected(tokens.sign(("{" + base + ",\"sub\":\"u-1\",\"sub\":\"u-2\"}").getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.sign(("{" + base + ",\"sub\":\"jean.dupont@hopital.tn\"}")
                .getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.sign(("{\"iss\":\"" + TestTokens.ISSUER + "\",\"aud\":\"medimage-api\",\"jti\":\"j\","
                + "\"iat\":\"2026-11-30T09:59:00\",\"exp\":\"2026-11-30T10:03:00Z\",\"sub\":\"u-1\"}")
                .getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.sign(("{" + base + ",\"sub\":\"u-1\",\"roles\":\"clinicien\"}")
                .getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.sign(("{" + base + ",\"sub\":\"u-1\"} {}").getBytes(StandardCharsets.UTF_8)));
        // Témoin : le même message bien formé est accepté.
        assertTrue(verifier.verify(tokens.sign(("{" + base + ",\"sub\":\"u-1\"}").getBytes(StandardCharsets.UTF_8)))
                .roles().isEmpty());
    }

    @Test
    @DisplayName("Pied : forme exacte {\"kid\":\"k4.pid.…\"}")
    void footerFormat() {
        Footer f = new Footer(tokens.paserkId);
        assertEquals("{\"kid\":\"" + tokens.paserkId + "\"}", new String(f.toBytes(), StandardCharsets.UTF_8));
        assertEquals(f, Footer.parse(f.toBytes()));
        assertThrows(IllegalArgumentException.class, () -> new Footer("zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN"));
    }
}
