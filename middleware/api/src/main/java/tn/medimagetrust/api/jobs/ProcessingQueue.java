package tn.medimagetrust.api.jobs;

import jakarta.annotation.Resource;
import jakarta.enterprise.concurrent.ManagedExecutorService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.ServiceUnavailableException;

import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

/**
 * Traitements d'image et envois de fichiers, bornés (SEC08, §7.3).
 *
 * <ul>
 *   <li>Traitements : pool {@code medimage-imaging} de WildFly ({@code limits.cli} : 4 fils, file de 20). File
 *       pleine : 503 avec {@code Retry-After}, rien n'est mis en attente ailleurs. Une tâche en file ne porte que des
 *       identifiants : elle lit son fichier chiffré quand elle commence, jamais avant.</li>
 *   <li>Envois : {@value #UPLOADS} corps de requête de 80 Mio au plus en mémoire en même temps ; au-delà, 503.</li>
 * </ul>
 */
@ApplicationScoped
public class ProcessingQueue {

    /** Envois lus en même temps. */
    public static final int UPLOADS = 3;
    /** Délai conseillé au client, en secondes. */
    public static final long RETRY_AFTER_SECONDS = 15;

    private final Semaphore uploads = new Semaphore(UPLOADS);

    @Resource(lookup = "java:jboss/ee/concurrency/executor/medimage-imaging")
    ManagedExecutorService managed;

    private final Executor given;

    /** Bean CDI : pool de WildFly. */
    public ProcessingQueue() {
        this(null);
    }

    /** Exécuteur donné (tests). */
    public ProcessingQueue(Executor executor) {
        this.given = executor;
    }

    /**
     * Confie une tâche au pool.
     *
     * @throws ServiceUnavailableException file pleine ou pool arrêté (503, {@code Retry-After}) ; la tâche n'est pas
     *                                     lancée
     */
    public void submit(Runnable task) {
        Objects.requireNonNull(task, "tâche");
        try {
            (given != null ? given : managed).execute(task);
        } catch (RejectedExecutionException e) {
            throw busy();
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

    private static ServiceUnavailableException busy() {
        return new ServiceUnavailableException(RETRY_AFTER_SECONDS);
    }
}
