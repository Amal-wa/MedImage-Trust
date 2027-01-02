package tn.medimagetrust.api.jobs;

import jakarta.ws.rs.ServiceUnavailableException;

/** Calcul arrêté après {@link ProcessingQueue#TIME_LIMIT} (SEC08) : 503 pour un contrôle de copie ou un import, émission annulée sinon. */
public final class ProcessingTimeoutException extends ServiceUnavailableException {
    private static final long serialVersionUID = 1L;

    ProcessingTimeoutException() {
        super(ProcessingQueue.RETRY_AFTER_SECONDS);
    }
}
