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
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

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
        }), "api", Clock.systemUTC(), Runnable::run));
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

    /** Temps du filtre pour 50 réponses données en même temps, la plus lente. */
    private static Duration slowest(ServerErrorFilter filter, int status) throws Exception {
        CountDownLatch together = new CountDownLatch(1);
        Callable<Long> call = () -> {
            var request = new FakeRequest().path("/images").context();
            var response = response(status);
            together.await();
            long start = System.nanoTime();
            filter.filter(request, response);
            return System.nanoTime() - start;
        };
        long worst = 0;
        try (var pool = Executors.newFixedThreadPool(50)) {
            var calls = new ArrayList<java.util.concurrent.Future<Long>>();
            for (int i = 0; i < 50; i++) {
                calls.add(pool.submit(call));
            }
            together.countDown();
            for (var f : calls) {
                worst = Math.max(worst, f.get(20, TimeUnit.SECONDS));
            }
        }
        return Duration.ofNanos(worst);
    }

    @Test
    @DisplayName("SEC-R04 : base qui ne répond pas, 50 réponses 5xx en même temps : aucune n'attend ; 32 gardées, les autres au journal du serveur")
    void callerNeverWaits() throws Exception {
        CountDownLatch timeout = new CountDownLatch(1);
        try (LogCapture log = new LogCapture(); var background = Executors.newCachedThreadPool()) {
            ServerErrorFilter filter = new ServerErrorFilter(new ServerErrors(new DataSessions(() -> {
                try {
                    timeout.await(); // connexion sans réponse
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new IllegalStateException("délai de connexion");
            }), "api", Clock.systemUTC(), background));
            try {
                Duration ok = slowest(filter, 200);
                Duration failing = slowest(filter, 503);
                // La base est toujours bloquée : une seule attente dans l'appelant ferait échouer f.get().
                assertTrue(failing.compareTo(ok.plusMillis(500)) < 0, "réponses 200 : " + ok + ", réponses 503 : " + failing);
                assertEquals(50 - ServerErrors.PLACES, log.lines().size());
                assertTrue(log.lines().stream().allMatch(l -> l.endsWith("(trop d'erreurs en attente)")), log.lines().toString());
            } finally {
                timeout.countDown();
            }
            background.shutdown();
            assertTrue(background.awaitTermination(20, TimeUnit.SECONDS));
            assertEquals(50, log.lines().size(), "chaque erreur non comptée laisse une ligne");
            filter.filter(new FakeRequest().path("/images").context(), response(500));
            assertTrue(log.lines().getLast().endsWith("(RejectedExecutionException)"), "exécuteur arrêté : " + log.lines().getLast());
        }
    }

    @Test
    @DisplayName("SEC-R04 : exécuteur plein, puis disponible : les places sont rendues")
    void placesComeBack() {
        boolean[] full = {true};
        List<Runnable> ran = new ArrayList<>();
        ServerErrors errors = new ServerErrors(new DataSessions(() -> {
            throw new IllegalStateException("base absente");
        }), "api", Clock.systemUTC(), task -> {
            if (full[0]) {
                throw new RejectedExecutionException();
            }
            ran.add(task);
            task.run();
        });
        try (LogCapture log = new LogCapture()) {
            for (int i = 0; i < 2 * ServerErrors.PLACES; i++) {
                errors.count(500);
            }
            full[0] = false;
            errors.count(500);
            assertEquals(1, ran.size());
            assertEquals(2 * ServerErrors.PLACES + 1, log.lines().size());
            assertTrue(log.lines().stream().noneMatch(l -> l.contains("trop d'erreurs")), "aucune place perdue");
        }
    }
}
