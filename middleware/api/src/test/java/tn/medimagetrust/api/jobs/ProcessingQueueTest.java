package tn.medimagetrust.api.jobs;

import jakarta.ws.rs.ServiceUnavailableException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("File de traitement et envois bornés : au-delà, 503 avec Retry-After")
class ProcessingQueueTest {

    private static void assertBusy(ServiceUnavailableException e) {
        assertEquals(503, e.getResponse().getStatus());
        assertEquals("15", e.getResponse().getHeaderString("Retry-After"));
    }

    @Test
    @DisplayName("File pleine : 503, la tâche refusée n'est jamais lancée ; place libérée : acceptée")
    void fullQueue() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger done = new AtomicInteger();
        // Même forme que le pool de WildFly (fils fixes, file bornée, refus), en plus petit.
        ThreadPoolExecutor pool = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(2));
        try {
            ProcessingQueue queue = new ProcessingQueue(pool);
            Runnable task = () -> {
                try {
                    release.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                done.incrementAndGet();
            };
            for (int i = 0; i < 3; i++) {
                queue.submit(task);
            }
            assertBusy(assertThrows(ServiceUnavailableException.class, () -> queue.submit(task)));
            release.countDown();
        } finally {
            pool.shutdown();
        }
        assertTrue(pool.awaitTermination(20, TimeUnit.SECONDS));
        assertEquals(3, done.get());
        assertBusy(assertThrows(ServiceUnavailableException.class, () -> new ProcessingQueue(pool).submit(() -> { })));
    }

    @Tag("SEC08")
    @Test
    @DisplayName("Émissions : deux calculs à la fois ; copies envoyées : deux à la fois, la troisième est refusée")
    void computationsAndDownloads() throws Exception {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        AtomicInteger running = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        try (ExecutorService pool = Executors.newFixedThreadPool(6)) {
            for (int i = 0; i < 6; i++) {
                pool.submit(() -> queue.compute(() -> {
                    most.accumulateAndGet(running.incrementAndGet(), Math::max);
                    try {
                        Thread.sleep(30);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    running.decrementAndGet();
                }));
            }
        }
        assertEquals(2, most.get());
        queue.beginDownload();
        queue.beginDownload();
        assertBusy(assertThrows(ServiceUnavailableException.class, queue::beginDownload));
        queue.endDownload();
        queue.beginDownload();
    }

    @Tag("SEC08")
    @Test
    @DisplayName("SEC08 : calcul de plus de 30 s arrêté à l'étape suivante, attente non comptée ; place rendue ; sans effet ailleurs")
    void computationTimeLimit() {
        AtomicLong nanos = new AtomicLong(Duration.ofHours(5).toNanos());
        ProcessingQueue queue = new ProcessingQueue(Runnable::run, nanos::get);
        for (int i = 0; i <= ProcessingQueue.COMPUTATIONS; i++) {
            AtomicInteger steps = new AtomicInteger();
            Runnable work = () -> {
                nanos.addAndGet(ProcessingQueue.TIME_LIMIT.toNanos());
                ProcessingQueue.checkpoint();
                steps.incrementAndGet();
                nanos.incrementAndGet();
                ProcessingQueue.checkpoint();
                steps.incrementAndGet();
            };
            assertThrows(ProcessingTimeoutException.class, () -> queue.compute(work));
            assertEquals(1, steps.get(), "30 s exactement : permis");
            assertBusy(assertThrows(ProcessingTimeoutException.class, () -> queue.check(() -> {
                work.run();
                return "fini";
            })));
        }
        ProcessingQueue.checkpoint();
        assertEquals("fait", queue.check(() -> "fait"));
    }

    @Test
    @DisplayName("Contrôle d'une copie : places de calcul partagées avec les émissions ; attente interrompue : 503 ; place rendue")
    void checksShareComputations() throws Exception {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        CountDownLatch inside = new CountDownLatch(ProcessingQueue.COMPUTATIONS);
        CountDownLatch release = new CountDownLatch(1);
        try (ExecutorService pool = Executors.newFixedThreadPool(ProcessingQueue.COMPUTATIONS + 1)) {
            for (int i = 0; i < ProcessingQueue.COMPUTATIONS; i++) {
                pool.submit(() -> queue.compute(() -> {
                    inside.countDown();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }));
            }
            assertTrue(inside.await(20, TimeUnit.SECONDS));
            Thread.currentThread().interrupt();
            assertBusy(assertThrows(ServiceUnavailableException.class, () -> queue.check(() -> "lancé trop tôt")));
            assertTrue(Thread.interrupted());

            Future<Long> waiting = pool.submit(() -> queue.check(release::getCount));
            release.countDown();
            assertEquals(0L, waiting.get(20, TimeUnit.SECONDS), "lancé seulement une fois une place rendue");
        }
        for (int i = 0; i <= ProcessingQueue.COMPUTATIONS; i++) {
            assertThrows(IllegalStateException.class, () -> queue.check(() -> {
                throw new IllegalStateException("calcul interrompu");
            }));
        }
        assertEquals("fait", queue.check(() -> "fait"));
    }

    @Test
    @DisplayName("Envois : trois places ; la quatrième est refusée ; place rendue même après une erreur")
    void uploads() throws Exception {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        CountDownLatch inside = new CountDownLatch(ProcessingQueue.UPLOADS);
        CountDownLatch release = new CountDownLatch(1);
        try (ExecutorService clients = Executors.newFixedThreadPool(ProcessingQueue.UPLOADS)) {
            for (int i = 0; i < ProcessingQueue.UPLOADS; i++) {
                clients.submit(() -> queue.upload(() -> {
                    inside.countDown();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    throw new IllegalStateException("envoi interrompu");
                }));
            }
            assertTrue(inside.await(20, TimeUnit.SECONDS));
            assertBusy(assertThrows(ServiceUnavailableException.class, () -> queue.upload(() -> "lu")));
            release.countDown();
        }
        for (int i = 0; i <= ProcessingQueue.UPLOADS; i++) {
            assertEquals("lu", queue.upload(() -> "lu"));
        }
    }
}
