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
            tokens::lookup, (tid, id) -> revocations.isRevoked(UUID.fromString(tid), id),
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
