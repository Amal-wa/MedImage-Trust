package tn.medimagetrust.iam.testsupport;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.TokenRevocationList;
import tn.medimagetrust.common.security.UsedTokenList;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/** Petits objets de test : horloge réglable, audit et révocation en mémoire, requêtes HTTP simulées. */
public final class TestSupport {

    private TestSupport() {
    }

    /** Horloge que le test fait avancer. */
    public static final class MutableClock extends Clock {
        private volatile Instant now;

        public MutableClock(Instant start) {
            this.now = start;
        }

        public void advance(Duration d) {
            now = now.plus(d);
        }

        public void set(Instant t) {
            now = t;
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    /** Audit en mémoire ; {@link #fail} simule une panne. */
    public static final class RecordingAuditSink implements AuditSink {
        public final List<AuditEvent> events = Collections.synchronizedList(new ArrayList<>());
        public volatile boolean fail;

        @Override
        public void record(AuditEvent event) {
            if (fail) {
                throw new IllegalStateException("journal en panne");
            }
            events.add(event);
        }
    }

    /** Liste de révocation en mémoire (sources de test seulement). */
    public static final class InMemoryRevocationList implements TokenRevocationList, UsedTokenList {
        /** Entrées écrites par {@link #revoke} (jetons d'accès, familles). */
        public final Map<String, Instant> revoked = new ConcurrentHashMap<>();
        /** Entrées écrites par {@link #markUsed} (codes et jetons de rafraîchissement consommés). */
        public final Map<String, Instant> used = new ConcurrentHashMap<>();

        /**
         * Une seule liste, comme la table {@code revoked_token} : un {@code jti} inscrit par l'une ou l'autre voie est
         * révoqué ; les deux dictionnaires ne servent qu'à distinguer, dans les tests, une révocation d'une
         * consommation.
         */
        @Override
        public synchronized boolean isRevoked(String jti) {
            return revoked.containsKey(jti) || used.containsKey(jti);
        }

        @Override
        public synchronized void revoke(String jti, Instant exp) {
            revoked.put(jti, exp);
        }

        /** Usage unique : comme {@code insert … on conflict do nothing} sur {@code revoked_token}. */
        @Override
        public synchronized boolean markUsed(String jti, Instant exp) {
            if (isRevoked(jti)) {
                return false;
            }
            used.put(jti, exp);
            return true;
        }
    }

    /** Formulaire {@code application/x-www-form-urlencoded}. */
    public static MultivaluedMap<String, String> form(String... pairs) {
        MultivaluedMap<String, String> m = new MultivaluedHashMap<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            if (pairs[i + 1] != null) {
                m.add(pairs[i], pairs[i + 1]);
            }
        }
        return m;
    }

    /** En-têtes HTTP simulés, insensibles à la casse (paires nom, valeur ; un nom répété donne deux valeurs). */
    public static HttpHeaders headers(String... pairs) {
        Map<String, List<String>> map = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            map.computeIfAbsent(pairs[i], k -> new ArrayList<>()).add(pairs[i + 1]);
        }
        return (HttpHeaders) Proxy.newProxyInstance(TestSupport.class.getClassLoader(),
                new Class<?>[] {HttpHeaders.class}, (p, m, a) -> switch (m.getName()) {
                    case "getRequestHeader" -> map.get((String) a[0]);
                    case "getHeaderString" -> map.containsKey((String) a[0])
                            ? String.join(",", map.get((String) a[0])) : null;
                    case "toString" -> "FakeHeaders";
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == a[0];
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }

    /** Requête servlet simulée : seule l'adresse de la connexion et {@code X-Forwarded-For} sont lus. */
    public static HttpServletRequest connection(String remoteAddress, String... forwardedFor) {
        return (HttpServletRequest) Proxy.newProxyInstance(TestSupport.class.getClassLoader(),
                new Class<?>[] {HttpServletRequest.class}, (p, m, a) -> switch (m.getName()) {
                    case "getRemoteAddr" -> remoteAddress;
                    case "getHeaders" -> "X-Forwarded-For".equalsIgnoreCase((String) a[0])
                            ? Collections.enumeration(List.of(forwardedFor)) : Collections.emptyEnumeration();
                    case "toString" -> "FakeConnection";
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == a[0];
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }
}
