package tn.medimagetrust.api.rest;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.dicom.DicomReader;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fichier DICOM envoyé dans le corps d'une requête : taille annoncée obligatoire, corps lu dans une place réservée de
 * {@link ProcessingQueue}, empreinte recalculée et comparée à {@code Repr-Digest}.
 */
final class Upload {

    private static final Pattern REPR_DIGEST = Pattern.compile("sha-256=:([A-Za-z0-9+/]{43}=):");
    private static final Pattern LENGTH = Pattern.compile("[0-9]{1,18}");
    private static final int UNPROCESSABLE = 422;
    /** Durée totale de réception d'un fichier : le délai d'envoi de la PWA. */
    private static final Duration UPLOAD_TIME = Duration.ofSeconds(120);

    /** Octets reçus et leur empreinte, calculée ici. */
    record File(byte[] bytes, byte[] sha256) {
    }

    /** Corps pas encore lu ; à lire une fois, dans la place réservée. */
    interface Body {
        /**
         * @param mismatch lancé si l'empreinte diffère de celle annoncée, avant la réponse 422
         */
        File read(Runnable mismatch);
    }

    private final InputStream in;
    private final int size;
    private final byte[] expected;
    private final Clock clock;
    private boolean started;

    private Upload(InputStream in, int size, byte[] expected, Clock clock) {
        this.in = in;
        this.size = size;
        this.expected = expected;
        this.clock = clock;
    }

    /** En-têtes contrôlés : absents ou mal formés, 400 ; taille au-delà de la limite, 413. Rien n'est lu. */
    static Upload of(String reprDigest, String length, InputStream body, Clock clock) {
        Matcher announced = REPR_DIGEST.matcher(reprDigest == null ? "" : reprDigest);
        if (!announced.matches() || length == null || !LENGTH.matcher(length).matches() || body == null) {
            throw new BadRequestException();
        }
        long size = Long.parseLong(length);
        if (size > DicomReader.MAX_FILE_BYTES) {
            throw new ClientErrorException(Response.Status.REQUEST_ENTITY_TOO_LARGE);
        }
        if (size == 0) {
            throw new BadRequestException();
        }
        return new Upload(body, (int) size, Base64.getDecoder().decode(announced.group(1)), clock);
    }

    /**
     * Lance {@code before}, puis {@code work} dans une place d'envoi. Refus avant la lecture du corps : le corps est lu et
     * jeté, hors de la place, sinon le serveur coupe la connexion et le client perd souvent la réponse.
     */
    <T> T receive(ProcessingQueue queue, Runnable before, Function<Body, T> work) {
        try {
            before.run();
            return queue.upload(() -> work.apply(this::file));
        } catch (RuntimeException e) {
            if (!started) {
                discard(in, clock);
            }
            throw e;
        }
    }

    /** Taille annoncée, contrôlée. */
    long size() {
        return size;
    }

    private File file(Runnable mismatch) {
        started = true;
        byte[] bytes = read();
        byte[] sha256 = StoredDicom.sha256(bytes);
        if (!MessageDigest.isEqual(expected, sha256)) {
            mismatch.run();
            throw new ClientErrorException(UNPROCESSABLE);
        }
        return new File(bytes, sha256);
    }

    /**
     * Exactement {@code size} octets : corps plus court ou plus long que la taille annoncée, refus. Durée totale
     * bornée : un envoi très lent ne garde pas une des places réservées.
     */
    private byte[] read() {
        try {
            Instant deadline = clock.instant().plus(UPLOAD_TIME);
            byte[] file = new byte[size];
            int done = 0;
            while (done < size) {
                int n = in.read(file, done, Math.min(size - done, 64 * 1024));
                if (n < 0) {
                    throw new BadRequestException();
                }
                done += n;
                if (clock.instant().isAfter(deadline)) {
                    throw new ClientErrorException(Response.Status.REQUEST_TIMEOUT);
                }
            }
            if (in.read() == -1) {
                return file;
            }
        } catch (IOException e) {
            throw new BadRequestException();
        }
        throw new BadRequestException();
    }

    /** Lit et jette le reste d'un corps, sans le garder en mémoire, dans la même durée totale que {@link #read}. */
    static void discard(InputStream in, Clock clock) {
        Instant deadline = clock.instant().plus(UPLOAD_TIME);
        byte[] buffer = new byte[64 * 1024];
        try {
            while (in.read(buffer) >= 0 && clock.instant().isBefore(deadline)) {
                // rien à garder
            }
        } catch (IOException e) {
            SafeLog.warn("Corps d'un envoi refusé non lu en entier ({0})", e.getClass().getSimpleName());
        }
    }
}
