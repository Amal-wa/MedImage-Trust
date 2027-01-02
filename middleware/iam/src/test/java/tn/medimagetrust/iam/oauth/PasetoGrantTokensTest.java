package tn.medimagetrust.iam.oauth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.keys.LocalKeySchedule;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Codes d'autorisation et jetons de rafraîchissement sans état ({@link PasetoGrantTokens}, PASETO {@code v4.local}) :
 * chiffrés, authentifiés, liés au client et à la {@code redirect_uri} (assertion implicite), types séparés, tenant
 * unique, clé choisie dans un jeu fermé ; toute altération rend le jeton illisible.
 */
@Tag("SEC02")
@DisplayName("Codes et jetons de rafraîchissement PASETO v4.local : chiffrés, liés, non altérables")
class PasetoGrantTokensTest {

    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");
    /** Tenant d'établissement (UUID canonique). */
    private static final String TID = "6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04";
    private static final String CLIENT = "pwa";
    private static final String REDIRECT = "https://www.medimage.test/connexion/retour";

    private final TestSupport.MutableClock clock = new TestSupport.MutableClock(T0);
    private final TestSigningKeyProvider keys = new TestSigningKeyProvider(T0.minus(Duration.ofDays(1)));
    private final SecureRandom random = new SecureRandom();
    private final PasetoGrantTokens grants = new PasetoGrantTokens(keys, CLIENT, clock, random);

    private String id() {
        byte[] b = new byte[16];
        random.nextBytes(b);
        return Base64Url.encode(b);
    }

    private GrantTokens.Code code(String tid) {
        return new GrantTokens.Code(tid, UUID.randomUUID(), CLIENT, REDIRECT, "A".repeat(43), id(), id(), T0,
                List.of("pwd", "otp", "mfa"), T0, T0.plusSeconds(60));
    }

    private GrantTokens.Refresh refresh(String tid) {
        return new GrantTokens.Refresh(tid, UUID.randomUUID(), CLIENT, id(), id(), T0, List.of("pwd", "otp", "mfa"),
                T0, T0.plus(Duration.ofMinutes(15)));
    }

    @Test
    @DisplayName("Aller-retour : revendications retrouvées (tid, sub, client_id, redirect_uri, code_challenge, jti, fam)")
    void roundTrip() {
        GrantTokens.Code c = code(TID);
        String token = grants.sealCode(c);
        assertTrue(token.startsWith("v4.local."));
        assertEquals(c, grants.openCode(token, CLIENT, REDIRECT).orElseThrow());
        GrantTokens.Refresh r = refresh(TID);
        assertEquals(r, grants.openRefresh(grants.sealRefresh(r)).orElseThrow());
        assertNotEquals(grants.sealCode(c), token, "nonce aléatoire : deux chiffrements différents");
    }

    @Test
    @DisplayName("Chiffré : ni le compte, ni la redirect_uri, ni le défi PKCE ne sont lisibles dans le jeton")
    void confidential() {
        GrantTokens.Code c = code(TID);
        String token = grants.sealCode(c);
        String body = new String(Base64Url.decode(token.substring("v4.local.".length()).split("\\.")[0]),
                StandardCharsets.ISO_8859_1);
        for (String clear : new String[] {c.sub().toString(), REDIRECT, c.codeChallenge(), c.jti(), "client_id"}) {
            assertFalse(token.contains(clear) || body.contains(clear), clear);
        }
    }

    @Test
    @DisplayName("Assertion implicite : autre client ou autre redirect_uri → illisible")
    void boundToClientAndRedirect() {
        String token = grants.sealCode(code(TID));
        assertTrue(grants.openCode(token, "autre", REDIRECT).isEmpty());
        assertTrue(grants.openCode(token, CLIENT, REDIRECT + "/").isEmpty());
        assertTrue(grants.openCode(token, CLIENT, "https://www.medimage.test/autre").isEmpty());
        assertTrue(grants.openCode(token, null, REDIRECT).isEmpty());
        PasetoGrantTokens otherClient = new PasetoGrantTokens(keys, "autre", clock, random);
        assertTrue(otherClient.openRefresh(grants.sealRefresh(refresh(TID))).isEmpty(),
                "jeton de rafraîchissement lié au client enregistré");
    }

    @Test
    @DisplayName("Types séparés : un code n'est pas un jeton de rafraîchissement, ni l'inverse")
    void noTypeConfusion() {
        String code = grants.sealCode(code(TID));
        String refresh = grants.sealRefresh(refresh(TID));
        assertTrue(grants.openRefresh(code).isEmpty());
        assertTrue(grants.openCode(refresh, CLIENT, REDIRECT).isEmpty());
    }

    @Test
    @DisplayName("Tenant : seul un UUID canonique d'établissement est accepté ; « default » (avant le multi-tenant), plateforme, "
            + "majuscules et texte libre refusés")
    void tenantOnly() {
        for (String tid : new String[] {Tenant.DEFAULT, "autre-tenant", "00000000-0000-0000-0000-000000000000",
                TID.toUpperCase(java.util.Locale.ROOT), "", "{" + TID + "}"}) {
            assertTrue(grants.openCode(grants.sealCode(code(tid)), CLIENT, REDIRECT).isEmpty(), tid);
            assertTrue(grants.openRefresh(grants.sealRefresh(refresh(tid))).isEmpty(), tid);
        }
        String other = "0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e";
        assertEquals(other, grants.openRefresh(grants.sealRefresh(refresh(other))).orElseThrow().tid());
    }

    @Test
    @DisplayName("Altération : chaque caractère du corps, le pied, l'en-tête → illisible ; jamais d'exception")
    void tampering() {
        String token = grants.sealRefresh(refresh(TID));
        int dot = token.lastIndexOf('.');
        for (int i = "v4.local.".length(); i < dot; i += 7) {
            char ch = token.charAt(i);
            String t = token.substring(0, i) + (ch == 'A' ? 'B' : 'A') + token.substring(i + 1);
            assertTrue(grants.openRefresh(t).isEmpty(), "position " + i);
        }
        assertTrue(grants.openRefresh(token.substring(0, dot)).isEmpty(), "sans pied");
        assertTrue(grants.openRefresh(token.replace("v4.local.", "v4.public.")).isEmpty(), "autre en-tête");
        assertTrue(grants.openRefresh(token.replace("v4.local.", "v3.local.")).isEmpty(), "autre version");
        for (String junk : new String[] {null, "", "v4.local.", "v4.local..", "x".repeat(10_000)}) {
            assertTrue(grants.openRefresh(junk).isEmpty(), String.valueOf(junk).length() + " caractères");
        }
    }

    @Test
    @DisplayName("Clés : autre magasin → illisible ; rotation : l'ancienne clé lit encore 8 h 05, puis plus")
    void keys() {
        TestSigningKeyProvider other = new TestSigningKeyProvider(T0.minus(Duration.ofDays(1)));
        String token = grants.sealRefresh(refresh(TID));
        assertTrue(new PasetoGrantTokens(other, CLIENT, clock, random).openRefresh(token).isEmpty(), "autre clé");

        String newKey = keys.addLocalKey(T0.plus(Duration.ofMinutes(1)));
        clock.set(T0.plus(Duration.ofMinutes(1)));
        String newer = grants.sealRefresh(refresh(TID));
        assertTrue(newer.endsWith(Base64Url.encode(("{\"kid\":\"" + newKey + "\"}").getBytes(StandardCharsets.UTF_8))),
                "nouvelle clé utilisée dès son activation");
        assertTrue(grants.openRefresh(token).isPresent(), "ancienne clé encore acceptée");
        clock.set(T0.plus(Duration.ofMinutes(1)).plus(LocalKeySchedule.GRACE));
        assertTrue(grants.openRefresh(token).isEmpty(), "ancienne clé retirée après 8 h 05");
        assertTrue(grants.openRefresh(newer).isPresent());
    }
}
