package tn.medimagetrust.iam.testsupport;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.TokenRevocationList;
import tn.medimagetrust.common.security.UsedTokenList;
import tn.medimagetrust.iam.store.IamStore;

import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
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
import java.util.UUID;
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
        /** Panne pour ce seul type d'événement, ou null. */
        public volatile AuditEventType failOn;

        @Override
        public void record(AuditEvent event) {
            if (fail || event.type() == failOn) {
                throw new IllegalStateException("journal en panne");
            }
            events.add(event);
        }
    }

    /** Liste de révocation en mémoire (sources de test seulement). */
    public static final class InMemoryRevocationList implements TokenRevocationList, UsedTokenList {
        /** Entrées écrites par {@link #revoke} (jetons d'accès, familles), clé {@code tenant/jti}. */
        public final Map<String, Instant> revoked = new ConcurrentHashMap<>();
        /** Entrées écrites par {@link #markUsed} (codes et jetons de rafraîchissement consommés), clé {@code tenant/jti}. */
        public final Map<String, Instant> used = new ConcurrentHashMap<>();

        /** Comptes dont l'état ferme les sessions, comme la table {@code account} lue par {@code revocation_reader}. */
        public volatile IamStore accounts;

        /** Même règle que la requête SQL : compte inconnu ou désactivé, rôles changés, ou session authentifiée avant la fermeture. */
        @Override
        public boolean isSessionClosed(UUID tenant, String subject, Instant authTime, Integer rolesVersion) {
            try {
                return accounts.findAccount(tenant, UUID.fromString(subject)).map(a -> a.disabled()
                        || rolesVersion == null || rolesVersion != a.rolesVersion()
                        || a.sessionsFrom() != null && authTime.isBefore(a.sessionsFrom())).orElse(true);
            } catch (RuntimeException e) {
                return true;
            }
        }

        private static String key(UUID tenant, String jti) {
            return tenant + "/" + jti;
        }

        /**
         * Une seule liste par tenant, comme la table {@code revoked_token} (clé {@code (tenant_id, jti)}) : un
         * {@code jti} inscrit par l'une ou l'autre voie est révoqué dans ce tenant, et seulement dans lui ; les deux
         * dictionnaires ne servent qu'à distinguer, dans les tests, une révocation d'une consommation.
         */
        @Override
        public synchronized boolean isRevoked(UUID tenant, String jti) {
            String k = key(tenant, jti);
            return revoked.containsKey(k) || used.containsKey(k);
        }

        /**
         * Vrai si {@code jti} est inscrit dans un tenant quelconque (tests où un seul tenant existe, et vérifications
         * par {@code new AccessTokenVerifier(..., Predicate<String>, ...)}).
         */
        public synchronized boolean isRevoked(String jti) {
            String suffix = "/" + jti;
            return revoked.keySet().stream().anyMatch(k -> k.endsWith(suffix))
                    || used.keySet().stream().anyMatch(k -> k.endsWith(suffix));
        }

        @Override
        public synchronized void revoke(UUID tenant, String jti, Instant exp) {
            revoked.put(key(tenant, jti), exp);
        }

        /** Usage unique : comme {@code insert … on conflict do nothing} sur {@code revoked_token}, par tenant. */
        @Override
        public synchronized boolean markUsed(UUID tenant, String jti, Instant exp) {
            if (isRevoked(tenant, jti)) {
                return false;
            }
            used.put(key(tenant, jti), exp);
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
    /** Valeur décodée d'un paramètre de la requête de l'en-tête {@code Location} ; null s'il est absent. */
    public static String locationParam(Response r, String name) {
        String location = r.getHeaderString("Location");
        String query = location == null ? null : URI.create(location).getRawQuery();
        if (query == null) {
            return null;
        }
        String value = null;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            String key = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
            if (key.equals(name)) {
                if (value != null) {
                    throw new AssertionError("paramètre " + name + " en double dans Location");
                }
                value = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return value;
    }

    /**
     * Refus de {@code /oauth/authorize} renvoyé au client (RFC 6749 §4.1.2.1) : 303 vers la {@code redirect_uri}
     * donnée, avec {@code error} et {@code iss}, jamais de {@code code}. Renvoie la valeur de {@code error}.
     */
    public static String authorizeError(Response r, String redirect) {
        if (r.getStatus() != 303) {
            throw new AssertionError("redirection d'erreur attendue, reçu " + r.getStatus() + " " + r.getEntity());
        }
        String location = r.getHeaderString("Location");
        if (location == null || !location.startsWith(redirect + "?")) {
            throw new AssertionError("redirection hors de la redirect_uri enregistrée : " + location);
        }
        if (locationParam(r, "code") != null) {
            throw new AssertionError("code émis dans un refus");
        }
        if (locationParam(r, "iss") == null) {
            throw new AssertionError("iss absent (RFC 9207)");
        }
        String error = locationParam(r, "error");
        if (error == null) {
            throw new AssertionError("error absent de la redirection");
        }
        return error;
    }

    /** {@link #authorizeError(Response, String)} pour la {@code redirect_uri} de {@link IamFixture}. */
    public static String authorizeError(Response r) {
        return authorizeError(r, IamFixture.REDIRECT);
    }
}
