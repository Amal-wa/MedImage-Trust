package tn.medimagetrust.common.watch;

import jakarta.ws.rs.container.ContainerResponseContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.LogCapture;
import tn.medimagetrust.common.testsupport.FakeRequest;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Décompte en base et alertes : {@code OperationsWatchPostgresTest} (api) et {@code SignInAlertsPostgresTest} (iam). */
@Tag("SEC-R04")
@DisplayName("SEC-R04 : réponses 5xx, base injoignable")
class ServerErrorsTest {

    private static ContainerResponseContext response(int status) {
        return (ContainerResponseContext) Proxy.newProxyInstance(ServerErrorsTest.class.getClassLoader(),
                new Class<?>[] {ContainerResponseContext.class}, (p, m, a) -> {
                    if (m.getName().equals("getStatus")) {
                        return status;
                    }
                    throw new UnsupportedOperationException(m.getName());
                });
    }

    @Test
    @DisplayName("SEC-R04 : base injoignable : une ligne par erreur dans le journal du serveur, aucune exception pour l'appelant")
    void databaseDown() {
        ServerErrorFilter filter = new ServerErrorFilter(new ServerErrors(new DataSessions(() -> {
            throw new IllegalStateException("base absente");
        }), "api", Clock.systemUTC()));
        try (LogCapture log = new LogCapture()) {
            for (int status : new int[] {200, 404, 429, 499}) {
                filter.filter(new FakeRequest().path("/images").context(), response(status));
            }
            assertEquals(List.of(), log.lines(), "seules les réponses 5xx sont comptées");
            filter.filter(new FakeRequest().path("/images").context(), response(500));
            filter.filter(new FakeRequest().path("/images").context(), response(503));
            assertEquals(2, log.lines().size());
            assertTrue(log.lines().getFirst().endsWith("Réponse 500 de api non comptée en base (IllegalStateException)"), log.lines().getFirst());
        }
    }
}
