package tn.medimagetrust.common.testsupport;

import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Footer;
import tn.medimagetrust.common.token.Paserk;
import tn.medimagetrust.common.token.PasetoV4Public;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Émetteur de jetons de test : paire Ed25519 tirée au hasard, revendications modifiables. */
public final class TestTokens {

    public static final String ISSUER = "https://iam.test/iam";
    public static final String AUDIENCE = "medimage-api";
    public static final Instant NOW = Instant.parse("2026-11-30T10:00:00Z");

    public final KeyPair keys;
    public final String paserkId;

    public TestTokens() {
        try {
            keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        paserkId = Paserk.k4Pid(keys.getPublic());
    }

    /** Recherche de clé qui ne connaît que la clé de ce générateur. */
    public Optional<PublicKey> lookup(String requestedKid) {
        return paserkId.equals(requestedKid) ? Optional.of(keys.getPublic()) : Optional.empty();
    }

    /** Revendications modifiables, valides par défaut à {@link #NOW}. */
    public static final class Claims {
        public String iss = ISSUER;
        public String sub = "u-7f3a9c";
        public List<String> aud = List.of(AUDIENCE);
        public Instant iat = NOW.minusSeconds(10);
        public Instant nbf = null;
        public Instant exp = NOW.minusSeconds(10).plus(Duration.ofMinutes(5));
        public String jti = "jti-0001";
        public List<String> roles = List.of(Roles.CLINICIEN);
        public Instant authTime = NOW.minusSeconds(60);
        public List<String> amr = List.of("pwd", "otp");
        public String fph = null;
        public String etab = "H1";

        public AccessTokenClaims build() {
            return new AccessTokenClaims(iss, sub, aud, iat, nbf, exp, jti, roles, authTime, amr, fph, etab);
        }
    }

    public static Claims claims() {
        return new Claims();
    }

    /** Jeton signé avec le pied {@code {"kid":…}} de ce générateur. */
    public String sign(Claims claims) {
        return sign(claims.build().toJson());
    }

    /** Jeton signé d'un message quelconque, avec le pied {@code {"kid":…}}. */
    public String sign(byte[] message) {
        return PasetoV4Public.sign(message, new Footer(paserkId).toBytes(), AccessTokenVerifier.IMPLICIT_ASSERTION,
                keys.getPrivate());
    }

    /** Jeton signé avec un pied quelconque. */
    public String signWithFooter(Claims claims, byte[] footer) {
        return PasetoV4Public.sign(claims.build().toJson(), footer, AccessTokenVerifier.IMPLICIT_ASSERTION,
                keys.getPrivate());
    }
}
