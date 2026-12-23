package tn.medimagetrust.common.testsupport;

import tn.medimagetrust.common.security.TokenRevocationList;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Liste de révocation en mémoire : <b>tests seulement</b> (aucune implémentation en mémoire en production). */
public final class InMemoryRevocationList implements TokenRevocationList {

    /** Clé {@code tenant/jti} : une liste par tenant, comme la clé {@code (tenant_id, jti)} de la table. */
    private final Map<String, Instant> revoked = new ConcurrentHashMap<>();

    @Override
    public boolean isRevoked(UUID tenant, String jti) {
        return revoked.containsKey(tenant + "/" + jti);
    }

    @Override
    public void revoke(UUID tenant, String jti, Instant exp) {
        revoked.put(tenant + "/" + jti, exp);
    }

    /** Sessions fermées : clé {@code tenant/sub}, instant à partir duquel une session vaut ({@link Instant#MAX} : aucune). */
    private final Map<String, Instant> sessionsFrom = new ConcurrentHashMap<>();

    /** Ferme les sessions d'un compte authentifiées avant {@code from}. */
    public void closeSessions(UUID tenant, String subject, Instant from) {
        sessionsFrom.put(tenant + "/" + subject, from);
    }

    @Override
    public boolean isSessionClosed(UUID tenant, String subject, Instant authTime) {
        Instant from = sessionsFrom.get(tenant + "/" + subject);
        return from != null && authTime.isBefore(from);
    }

    /** Vrai si {@code jti} est révoqué dans le tenant des jetons de test ({@link TestTokens#TENANT}). */
    public boolean isRevoked(String jti) {
        return isRevoked(TestTokens.TENANT_ID, jti);
    }

    /** Révocation dans le tenant des jetons de test ({@link TestTokens#TENANT}). */
    public void revoke(String jti, Instant exp) {
        revoke(TestTokens.TENANT_ID, jti, exp);
    }
}
