package tn.medimagetrust.common.token;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.testsupport.InMemoryRevocationList;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.time.Clock;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Famille d'un jeton d'accès ({@code fam}) : iam l'inscrit dans la liste de révocation quand il détecte un rejeu de
 * code ou de jeton de rafraîchissement, ou à la déconnexion ; tout jeton d'accès de cette famille est alors refusé,
 * sans qu'iam ait gardé la liste des jetons qu'il a émis.
 */
@Tag("SEC02")
@DisplayName("Jeton d'accès : famille (fam) révoquée → refus ; sans fam, comportement inchangé")
class AccessTokenFamilyTest {

    private static final String FAMILY = "famille-0000000001";

    private final TestTokens tokens = new TestTokens();
    private final InMemoryRevocationList revocations = new InMemoryRevocationList();
    private final AccessTokenVerifier verifier = new AccessTokenVerifier(TestTokens.ISSUER, TestTokens.AUDIENCE,
            tokens::lookup, revocations::isRevoked, Clock.fixed(TestTokens.NOW, ZoneOffset.UTC));

    private String withFamily(String fam) {
        AccessTokenClaims c = TestTokens.claims().build();
        return tokens.sign(new AccessTokenClaims(c.iss(), c.sub(), c.tid(), c.aud(), c.iat(), c.nbf(), c.exp(), c.jti(),
                c.roles(), c.authTime(), c.amr(), c.fph(), c.etab(), fam, c.rolesVersion()).toJson());
    }

    @Test
    @DisplayName("fam lue et rendue ; famille révoquée : refus, au message unique")
    void familyRevoked() {
        String token = withFamily(FAMILY);
        assertEquals(FAMILY, verifier.verify(token).fam());
        revocations.revoke(FAMILY, TestTokens.NOW.plusSeconds(600));
        InvalidTokenException e = assertThrows(InvalidTokenException.class, () -> verifier.verify(token));
        assertEquals(InvalidTokenException.MESSAGE, e.getMessage());
    }

    @Test
    @DisplayName("Sans fam : vérifié comme avant ; fam mal formée : refus à la lecture")
    void withoutFamily() {
        assertNull(verifier.verify(tokens.sign(TestTokens.claims())).fam());
        assertThrows(InvalidTokenException.class, () -> verifier.verify(withFamilyRaw("court")));
        assertThrows(InvalidTokenException.class, () -> verifier.verify(withFamilyRaw("famille avec espace")));
    }

    @Test
    @DisplayName("Liste de révocation en panne pendant le contrôle de la famille : refus (échec fermé)")
    void revocationDown() {
        AccessTokenVerifier down = new AccessTokenVerifier(TestTokens.ISSUER, TestTokens.AUDIENCE, tokens::lookup,
                jti -> {
                    if (FAMILY.equals(jti)) {
                        throw new IllegalStateException("panne");
                    }
                    return false;
                }, Clock.fixed(TestTokens.NOW, ZoneOffset.UTC));
        assertThrows(InvalidTokenException.class, () -> down.verify(withFamily(FAMILY)));
    }

    /** Message JSON écrit à la main : contourne le contrôle du constructeur, pour tester la lecture. */
    private String withFamilyRaw(String fam) {
        String json = new String(TestTokens.claims().build().toJson(), java.nio.charset.StandardCharsets.UTF_8);
        return tokens.sign((json.substring(0, json.length() - 1) + ",\"fam\":\"" + fam + "\"}")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
}
