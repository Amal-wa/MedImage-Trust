package tn.medimagetrust.common.token;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.testsupport.InMemoryRevocationList;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tenant du jeton d'accès : {@code tid} obligatoire, canonique, jamais la plateforme ; révocation propre au tenant
 * (chemin de production {@link AccessTokenVerifier#ofTenants}).
 */
@Tag("SEC02")
@DisplayName("Jeton d'accès multi-tenant : tid obligatoire, révocation de A sans effet sur B")
class AccessTokenTenantTest {

    private static final String OTHER = "0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e";

    private final TestTokens tokens = new TestTokens();
    private final InMemoryRevocationList revocations = new InMemoryRevocationList();
    private final AccessTokenVerifier verifier = AccessTokenVerifier.ofTenants(TestTokens.ISSUER, TestTokens.AUDIENCE,
            tokens::lookup, revocations.forVerifier(),
            Clock.fixed(TestTokens.NOW, ZoneOffset.UTC));

    private void assertRejected(String token) {
        InvalidTokenException e = assertThrows(InvalidTokenException.class, () -> verifier.verify(token));
        assertEquals(InvalidTokenException.MESSAGE, e.getMessage());
    }

    @Test
    @DisplayName("tid lu et rendu ; principal construit avec le même tenant")
    void tidRead() {
        AccessTokenClaims c = verifier.verify(tokens.sign(TestTokens.claims()));
        assertEquals(TestTokens.TENANT, c.tid());
        assertEquals(TestTokens.TENANT_ID, MedImagePrincipal.of(c).tid());
    }

    @Test
    @DisplayName("tid absent, vide, mal formé, en majuscules, « default » ou plateforme : refus au message unique")
    void tidRequired() {
        String base = "\"iss\":\"" + TestTokens.ISSUER + "\",\"sub\":\"u-1\",\"aud\":\"medimage-api\",\"jti\":\"j\","
                + "\"iat\":\"2026-11-30T09:59:00Z\",\"exp\":\"2026-11-30T10:03:00Z\"";
        assertRejected(tokens.sign(("{" + base + "}").getBytes(StandardCharsets.UTF_8)));
        for (String tid : new String[] {"", "default", TestTokens.TENANT.toUpperCase(), "H1",
                TenantIds.PLATFORM.toString()}) {
            assertRejected(tokens.sign(("{" + base + ",\"tid\":\"" + tid + "\"}").getBytes(StandardCharsets.UTF_8)));
        }
        assertRejected(tokens.sign(("{" + base + ",\"tid\":1}").getBytes(StandardCharsets.UTF_8)));
        assertRejected(tokens.sign(("{" + base + ",\"tid\":\"" + TestTokens.TENANT + "\",\"tid\":\"" + OTHER + "\"}")
                .getBytes(StandardCharsets.UTF_8)));
        assertThrows(IllegalArgumentException.class, () -> {
            TestTokens.Claims c = TestTokens.claims();
            c.tid = null;
            c.build();
        });
    }

    @Test
    @DisplayName("Révocation : le même jti révoqué dans B n'affecte pas le jeton de A ; révoqué dans A, il est refusé")
    void revocationPerTenant() {
        TestTokens.Claims a = TestTokens.claims();
        TestTokens.Claims b = TestTokens.claims();
        b.tid = OTHER;
        String tokenA = tokens.sign(a);
        String tokenB = tokens.sign(b);
        revocations.revoke(UUID.fromString(OTHER), a.jti, a.exp);
        assertEquals(TestTokens.TENANT, verifier.verify(tokenA).tid());
        assertRejected(tokenB);
        revocations.revoke(TestTokens.TENANT_ID, a.jti, a.exp);
        assertRejected(tokenA);
    }

    @Test
    @DisplayName("Sessions d'un compte fermées : tout jeton d'une authentification antérieure est refusé, quelle que soit sa "
            + "famille ; une authentification postérieure, un autre compte et un autre tenant ne sont pas touchés")
    void closedSessions() {
        TestTokens.Claims a = TestTokens.claims();
        a.authTime = TestTokens.NOW.minusSeconds(60);
        String first = tokens.sign(a);
        a.fam = "famille-0000000002";
        a.jti = "autre-jeton-000000001";
        String second = tokens.sign(a);
        TestTokens.Claims without = TestTokens.claims();
        without.authTime = null; // à défaut : instant d'émission
        String undated = tokens.sign(without);

        revocations.closeSessions(UUID.fromString(OTHER), a.sub, java.time.Instant.MAX);
        revocations.closeSessions(TestTokens.TENANT_ID, "u-autre", java.time.Instant.MAX);
        revocations.closeSessions(TestTokens.TENANT_ID, a.sub, a.authTime);
        assertEquals(a.sub, verifier.verify(first).sub(), "authentifié à l'instant de la fermeture ou après");
        revocations.closeSessions(TestTokens.TENANT_ID, a.sub, a.authTime.plusSeconds(1));
        assertRejected(first);
        assertRejected(second);
        revocations.closeSessions(TestTokens.TENANT_ID, a.sub, java.time.Instant.MAX);
        assertRejected(undated);
        AccessTokenVerifier down = AccessTokenVerifier.ofTenants(TestTokens.ISSUER, TestTokens.AUDIENCE, tokens::lookup,
                new AccessTokenVerifier.Revocations() {
                    @Override
                    public boolean isRevoked(String tid, String id) {
                        return false;
                    }

                    @Override
                    public boolean isSessionClosed(String tid, String sub, java.time.Instant authTime,
                                                   Integer rolesVersion) {
                        throw new IllegalStateException("base injoignable");
                    }
                }, Clock.fixed(TestTokens.NOW, ZoneOffset.UTC));
        assertThrows(InvalidTokenException.class, () -> down.verify(first), "échec fermé");
    }

    @Test
    @DisplayName("Rôles changés depuis l'émission : refus immédiat, même si le rôle retiré revient ; version absente ou future : refus ; "
            + "autre compte et autre tenant : sans effet")
    void rolesChanged() {
        TestTokens.Claims a = TestTokens.claims();
        String token = tokens.sign(a);
        assertEquals(1, verifier.verify(token).rolesVersion());
        revocations.setRolesVersion(UUID.fromString(OTHER), a.sub, 2);
        revocations.setRolesVersion(TestTokens.TENANT_ID, "u-autre", 2);
        verifier.verify(token);
        revocations.setRolesVersion(TestTokens.TENANT_ID, a.sub, 2);
        assertRejected(token);
        a.rolesVersion = 2;
        assertEquals(2, verifier.verify(tokens.sign(a)).rolesVersion());
        revocations.setRolesVersion(TestTokens.TENANT_ID, a.sub, 3); // rôle rendu : la version ne revient jamais
        assertRejected(token);
        for (Integer bad : new Integer[] {null, 1, 2, 4, Integer.MAX_VALUE}) {
            a.rolesVersion = bad;
            assertRejected(tokens.sign(a));
        }
    }

    @Test
    @DisplayName("roles_version d'un autre type, nulle, négative, à virgule ou trop grande : jeton refusé")
    void rolesVersionMalformed() {
        String good = new String(TestTokens.claims().build().toJson(), java.nio.charset.StandardCharsets.UTF_8);
        assertEquals(1, verifier.verify(tokens.sign(good.getBytes(java.nio.charset.StandardCharsets.UTF_8))).rolesVersion());
        for (String bad : java.util.List.of("\"1\"", "0", "-1", "1.5", "2147483648", "4294967297", "true", "null", "[1]")) {
            String json = good.replace("\"roles_version\":1", "\"roles_version\":" + bad);
            org.junit.jupiter.api.Assertions.assertNotEquals(good, json);
            assertRejected(tokens.sign(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
    }

    @Test
    @DisplayName("Famille révoquée dans un autre tenant : sans effet ; dans le même tenant : refus")
    void familyPerTenant() {
        TestTokens.Claims a = TestTokens.claims();
        a.fam = "famille-0000000001";
        String token = tokens.sign(a);
        revocations.revoke(UUID.fromString(OTHER), a.fam, a.exp);
        assertEquals(a.fam, verifier.verify(token).fam());
        revocations.revoke(TestTokens.TENANT_ID, a.fam, a.exp);
        assertRejected(token);
    }
}
