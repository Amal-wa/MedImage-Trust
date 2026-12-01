package tn.medimagetrust.common.security;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.testsupport.MutableClock;
import tn.medimagetrust.common.testsupport.TestTokens;
import tn.medimagetrust.common.token.JwkSet;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Faux serveur iam local ({@code com.sun.net.httpserver}) : cache, rechargement limité, iam injoignable. */
@Tag("SEC02")
@DisplayName("JwksKeyResolver : cache 5 min, rechargement au plus toutes les 30 s, refus si iam injoignable")
class JwksKeyResolverTest {

    private HttpServer server;
    private final AtomicInteger hits = new AtomicInteger();
    private final List<PublicKey> published = new ArrayList<>();
    private volatile int status = 200;
    private final MutableClock clock = new MutableClock(TestTokens.NOW);
    private URI uri;

    private static PublicKey newKey() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
    }

    private static String paserkId(PublicKey key) {
        return tn.medimagetrust.common.token.Paserk.k4Pid(key);
    }

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/.well-known/jwks.json", exchange -> {
            hits.incrementAndGet();
            byte[] body;
            synchronized (published) {
                body = JwkSet.of(published).toJson().getBytes(StandardCharsets.UTF_8);
            }
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/.well-known/jwks.json");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private JwksKeyResolver resolver() {
        return new JwksKeyResolver(uri, JwksKeyResolver.defaultClient(), clock, true);
    }

    private void publish(PublicKey key) {
        synchronized (published) {
            published.add(key);
        }
    }

    @Test
    @DisplayName("Cache de 5 min : une seule lecture avant 5 min, une nouvelle à 5 min")
    void cacheFiveMinutes() throws Exception {
        PublicKey k = newKey();
        publish(k);
        JwksKeyResolver r = resolver();
        assertTrue(r.resolve(paserkId(k)).isPresent());
        assertTrue(r.resolve(paserkId(k)).isPresent());
        clock.advance(Duration.ofMinutes(4).plusSeconds(59));
        assertTrue(r.resolve(paserkId(k)).isPresent());
        assertEquals(1, hits.get());
        clock.advance(Duration.ofSeconds(1));
        assertTrue(r.resolve(paserkId(k)).isPresent());
        assertEquals(2, hits.get());
    }

    @Test
    @DisplayName("kid inconnu : rechargement au plus une fois toutes les 30 s ; la nouvelle clé est ensuite trouvée")
    void unknownKidRateLimited() throws Exception {
        PublicKey k = newKey();
        publish(k);
        JwksKeyResolver r = resolver();
        assertTrue(r.resolve(paserkId(k)).isPresent());
        assertEquals(1, hits.get());
        clock.advance(Duration.ofSeconds(31));
        PublicKey rotated = newKey();
        for (int i = 0; i < 50; i++) {
            assertFalse(r.resolve("k4.pid.inconnu-" + i).isPresent());
        }
        assertEquals(2, hits.get(), "50 identifiants inconnus : une seule lecture");
        publish(rotated);
        clock.advance(Duration.ofSeconds(29));
        assertFalse(r.resolve(paserkId(rotated)).isPresent(), "moins de 30 s : pas de nouvelle lecture");
        assertEquals(2, hits.get());
        clock.advance(Duration.ofSeconds(1));
        assertTrue(r.resolve(paserkId(rotated)).isPresent(), "30 s plus tard : relecture, clé trouvée");
        assertEquals(3, hits.get());
    }

    @Test
    @DisplayName("iam injoignable et cache vide : refus")
    void unreachableEmptyCache() throws Exception {
        PublicKey k = newKey();
        publish(k);
        server.stop(0);
        JwksKeyResolver r = resolver();
        assertTrue(r.resolve(paserkId(k)).isEmpty());
    }

    @Test
    @DisplayName("iam injoignable : jeu expiré encore servi pendant 1 h, refus au-delà")
    void staleGrace() throws Exception {
        PublicKey k = newKey();
        publish(k);
        JwksKeyResolver r = resolver();
        assertTrue(r.resolve(paserkId(k)).isPresent());
        server.stop(0);
        clock.advance(Duration.ofMinutes(5).plus(Duration.ofMinutes(59)));
        assertTrue(r.resolve(paserkId(k)).isPresent(), "expiré depuis 59 min : encore servi");
        clock.advance(Duration.ofMinutes(1).plusSeconds(1));
        assertTrue(r.resolve(paserkId(k)).isEmpty(), "expiré depuis plus de 1 h : refus");
    }

    @Test
    @DisplayName("Réponse d'erreur d'iam : aucune clé")
    void errorStatus() throws Exception {
        PublicKey k = newKey();
        publish(k);
        status = 500;
        assertTrue(resolver().resolve(paserkId(k)).isEmpty());
    }

    @Test
    @DisplayName("Production : https obligatoire (http refusé, même en local)")
    void httpsRequired() {
        assertThrows(IllegalArgumentException.class, () -> new JwksKeyResolver(uri));
        assertThrows(IllegalArgumentException.class,
                () -> new JwksKeyResolver(URI.create("http://iam.example/.well-known/jwks.json"),
                        JwksKeyResolver.defaultClient(), clock, true));
        new JwksKeyResolver(URI.create("https://iam.example/.well-known/jwks.json"));
    }
}
