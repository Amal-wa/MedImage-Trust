package tn.medimagetrust.archfixture;

import tn.medimagetrust.common.token.AccessTokenVerifier;

import java.time.Clock;
import java.util.Optional;

/** Fixture du test d'architecture : vérificateur construit sans tenant (doit violer la règle 16). */
public final class TenantBlindVerifier {
    private TenantBlindVerifier() {}

    static AccessTokenVerifier verifier() {
        return new AccessTokenVerifier("https://iam.medimage.test", "medimage-api", kid -> Optional.empty(),
                jti -> true, Clock.systemUTC());
    }
}
