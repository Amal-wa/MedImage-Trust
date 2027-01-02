package tn.medimagetrust.common.watch;

import jakarta.ws.rs.container.ContainerResponseContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.testsupport.FakeRequest;
import tn.medimagetrust.common.testsupport.MutableClock;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

@Tag("SEC-R04")
@DisplayName("SEC-R04 : part des réponses 5xx sur cinq minutes")
class ServerErrorRateTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-01T10:00:00Z"));
    private final ServerErrorRate rate = new ServerErrorRate(clock);

    private void count(int times, int status) {
        for (int i = 0; i < times; i++) {
            rate.count(status);
        }
    }

    @Test
    @DisplayName("SEC-R04 : 2 % exactement : rien ; au-delà : alerte ; fenêtre passée : plus rien")
    void threshold() {
        count(245, 200);
        count(5, 503);
        assertEquals(Optional.empty(), rate.surge(), "5 sur 250 : 2 %");
        count(1, 500);
        assertEquals(Optional.of(new ServerErrorRate.Rate(6, 251)), rate.surge());
        clock.advance(Duration.ofMinutes(4));
        count(10, 404);
        assertEquals(Optional.of(new ServerErrorRate.Rate(6, 261)), rate.surge(), "un 404 n'est pas une erreur du serveur");
        clock.advance(Duration.ofMinutes(1));
        assertEquals(Optional.empty(), rate.surge());
    }

    @Test
    @DisplayName("SEC-R04 : moins de cinq erreurs, même sans autre requête : aucune alerte")
    void floor() {
        count(4, 500);
        assertEquals(Optional.empty(), rate.surge());
        count(1, 500);
        assertEquals(Optional.of(new ServerErrorRate.Rate(5, 5)), rate.surge());
    }

    @Test
    @DisplayName("SEC-R04 : toute réponse comptée par le filtre, sauf la sonde")
    void filter() {
        ContainerResponseContext response = (ContainerResponseContext) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {ContainerResponseContext.class}, (p, m, a) -> {
                    if (m.getName().equals("getStatus")) {
                        return 500;
                    }
                    throw new UnsupportedOperationException(m.getName());
                });
        for (int i = 0; i < 5; i++) {
            rate.filter(new FakeRequest().path("/health").context(), response);
            rate.filter(new FakeRequest().path("/images").context(), response);
        }
        assertEquals(Optional.of(new ServerErrorRate.Rate(5, 5)), rate.surge());
    }
}
