package tn.medimagetrust.common.testsupport;

import tn.medimagetrust.common.security.TokenRevocationList;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Liste de révocation en mémoire : <b>tests seulement</b> (aucune implémentation en mémoire en production). */
public final class InMemoryRevocationList implements TokenRevocationList {

    private final Map<String, Instant> revoked = new ConcurrentHashMap<>();

    @Override
    public boolean isRevoked(String jti) {
        return revoked.containsKey(jti);
    }

    @Override
    public void revoke(String jti, Instant exp) {
        revoked.put(jti, exp);
    }
}
