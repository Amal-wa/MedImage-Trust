package tn.medimagetrust.api.rest;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import tn.medimagetrust.api.jobs.ProcessingQueue;

/**
 * Place d'envoi d'une copie, gardée jusqu'à la fin de la requête : la copie est en mémoire tant que le client ne l'a pas
 * reçue. Le conteneur détruit cet objet après l'envoi, même interrompu : la place est toujours rendue.
 */
@RequestScoped
public class DownloadSlot {

    @Inject
    ProcessingQueue queue;

    private boolean held;

    /** Bean CDI. */
    public DownloadSlot() {
    }

    /** File donnée (tests). */
    DownloadSlot(ProcessingQueue queue) {
        this.queue = queue;
    }

    /** @throws jakarta.ws.rs.ServiceUnavailableException toutes les places sont prises */
    public void take() {
        if (!held) {
            queue.beginDownload();
            held = true;
        }
    }

    @PreDestroy
    void release() {
        if (held) {
            held = false;
            queue.endDownload();
        }
    }
}
