package tn.medimagetrust.api.jobs;

import jakarta.annotation.Resource;
import jakarta.enterprise.concurrent.ManagedExecutorService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.ServiceUnavailableException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Traitements d'image et envois de fichiers, bornés (SEC08, §7.3).
 *
 * <ul>
 *   <li>Traitements : pool {@code medimage-imaging} de WildFly ({@code limits.cli} : 4 fils, file de 20). File
 *       pleine : 503 avec {@code Retry-After}, rien n'est mis en attente ailleurs. Une tâche en file ne porte que des
 *       identifiants : elle lit son fichier chiffré quand elle commence, jamais avant.</li>
 *   <li>Envois : {@value #UPLOADS} corps de requête de 80 Mio au plus en mémoire en même temps ; au-delà, 503.</li>
 *   <li>Aperçus et masques : {@value #RENDERS} à la fois.</li>
 *   <li>Émissions : {@value #COMPUTATIONS} calculées à la fois, les autres tâches du pool attendent. Copies envoyées :
 *       {@value #DOWNLOADS} à la fois.</li>
 *   <li>Calcul : {@link #TIME_LIMIT} au plus, sans compter l'attente. Arrêt à l'étape suivante ({@link #checkpoint}) : aucun
 *       fil n'est tué, donc rien n'est laissé à moitié.</li>
 * </ul>
 */
@ApplicationScoped
public class ProcessingQueue {

    /** Envois lus en même temps, y compris une copie à vérifier, à analyser ou dont on extrait le lien. */
    public static final int UPLOADS = 3;
    /** Aperçus et masques rendus en même temps ; chacun relit un original de 80 Mio au plus. */
    public static final int RENDERS = 2;
    /** Attente d'une place de rendu, en secondes, avant le 503. */
    static final long RENDER_WAIT_SECONDS = 5;
    /** Attente d'une place de calcul par le contrôle d'une copie, en secondes, avant le 503. */
    static final long CHECK_WAIT_SECONDS = 30;
    /** Délai conseillé au client, en secondes. */
    public static final long RETRY_AFTER_SECONDS = 15;

    /**
     * Calculs lourds en même temps, émissions et contrôles de copies ensemble : chacun garde jusqu'à deux images de 80 Mio
     * en mémoire.
     */
    public static final int COMPUTATIONS = 2;
    /** Copies envoyées en même temps ; chacune est en mémoire jusqu'à la fin de l'envoi. */
    public static final int DOWNLOADS = 2;

    /** Tâches en attente au plus ; même valeur que la file de {@code medimage-imaging} ({@code limits.imaging.queue}). */
    public static final int QUEUED = 20;
    /** Durée d'un calcul, une fois sa place obtenue (SEC08). */
    public static final Duration TIME_LIMIT = Duration.ofSeconds(30);

    /** Fin du calcul en cours sur ce fil. */
    private record Deadline(LongSupplier nanos, long started) {
    }

    private static final ThreadLocal<Deadline> RUNNING = new ThreadLocal<>();

    private final Clock clock;
    private final LongSupplier nanos;
    private final Object state = new Object();
    private int queued;
    private Instant saturatedSince;

    private final Semaphore uploads = new Semaphore(UPLOADS);
    private final Semaphore computations = new Semaphore(COMPUTATIONS, true);
    private final Semaphore downloads = new Semaphore(DOWNLOADS);
    private final Semaphore renders = new Semaphore(RENDERS, true);

    @Resource(lookup = "java:jboss/ee/concurrency/executor/medimage-imaging")
    ManagedExecutorService managed;

    private final Executor given;

    /** Bean CDI : pool de WildFly. */
    public ProcessingQueue() {
        this(null);
    }

    /** Exécuteur donné (tests). */
    public ProcessingQueue(Executor executor) {
        this(executor, Clock.systemUTC(), System::nanoTime);
    }

    /** Exécuteur, horloge et chronomètre donnés (tests). */
    public ProcessingQueue(Executor executor, Clock clock, LongSupplier nanos) {
        this.given = executor;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nanos = Objects.requireNonNull(nanos, "nanos");
    }

    /**
     * Confie une tâche au pool.
     *
     * @throws ServiceUnavailableException file pleine ou pool arrêté (503, {@code Retry-After}) ; la tâche n'est pas
     *                                     lancée
     */
    public void submit(Runnable task) {
        Objects.requireNonNull(task, "tâche");
        moved(1, false);
        try {
            (given != null ? given : managed).execute(() -> {
                moved(-1, false);
                task.run();
            });
        } catch (RejectedExecutionException e) {
            moved(-1, true);
            throw busy();
        }
    }

    /** File pleine ou tâche refusée : saturée, jusqu'à ce qu'elle soit redescendue à la moitié. */
    private void moved(int change, boolean refused) {
        synchronized (state) {
            queued += change;
            if (refused || queued >= QUEUED) {
                saturatedSince = saturatedSince == null ? clock.instant() : saturatedSince;
            } else if (queued <= QUEUED / 2) {
                saturatedSince = null;
            }
        }
    }

    /** Depuis combien de temps la file est saturée ; zéro si elle ne l'est pas (SEC-R04). */
    public Duration saturatedFor() {
        synchronized (state) {
            return saturatedSince == null ? Duration.ZERO : Duration.between(saturatedSince, clock.instant());
        }
    }

    /**
     * Étape d'un calcul : l'arrête s'il dure depuis plus de {@link #TIME_LIMIT}. Sans effet hors d'une place de calcul.
     *
     * @throws ProcessingTimeoutException délai dépassé
     */
    public static void checkpoint() {
        Deadline d = RUNNING.get();
        if (d != null && d.nanos().getAsLong() - d.started() > TIME_LIMIT.toNanos()) {
            throw new ProcessingTimeoutException();
        }
    }

    private <T> T timed(Supplier<T> work) {
        RUNNING.set(new Deadline(nanos, nanos.getAsLong()));
        try {
            return work.get();
        } finally {
            RUNNING.remove();
        }
    }

    /**
     * Lit un envoi dans une place réservée.
     *
     * @throws ServiceUnavailableException toutes les places sont prises (503, {@code Retry-After})
     */
    public <T> T upload(Supplier<T> work) {
        if (!uploads.tryAcquire()) {
            throw busy();
        }
        try {
            return work.get();
        } finally {
            uploads.release();
        }
    }

    /**
     * Rend un aperçu dans une place réservée, après une courte attente (un écran demande l'aperçu puis le masque).
     *
     * @throws ServiceUnavailableException toutes les places restent prises (503, {@code Retry-After})
     */
    public <T> T render(Supplier<T> work) {
        return waiting(renders, RENDER_WAIT_SECONDS, work);
    }

    /**
     * Contrôle une copie dans une place de calcul partagée avec les émissions, après une attente bornée.
     *
     * @throws ServiceUnavailableException toutes les places restent prises (503, {@code Retry-After})
     */
    public <T> T check(Supplier<T> work) {
        return waiting(computations, CHECK_WAIT_SECONDS, () -> timed(work));
    }

    private static <T> T waiting(Semaphore places, long seconds, Supplier<T> work) {
        try {
            if (!places.tryAcquire(seconds, TimeUnit.SECONDS)) {
                throw busy();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw busy();
        }
        try {
            return work.get();
        } finally {
            places.release();
        }
    }

    /** Dans une tâche du pool : attend une place de calcul, puis lance {@code work}. */
    public void compute(Runnable work) {
        computations.acquireUninterruptibly();
        try {
            timed(() -> {
                work.run();
                return null;
            });
        } finally {
            computations.release();
        }
    }

    /**
     * Réserve une place d'envoi de copie ; {@link #endDownload} la rend.
     *
     * @throws ServiceUnavailableException toutes les places sont prises (503, {@code Retry-After})
     */
    public void beginDownload() {
        if (!downloads.tryAcquire()) {
            throw busy();
        }
    }

    public void endDownload() {
        downloads.release();
    }

    private static ServiceUnavailableException busy() {
        return new ServiceUnavailableException(RETRY_AFTER_SECONDS);
    }
}
