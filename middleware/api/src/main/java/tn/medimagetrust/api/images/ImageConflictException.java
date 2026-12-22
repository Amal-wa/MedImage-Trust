package tn.medimagetrust.api.images;

/** Opération impossible dans l'état de l'image (409) : décision déjà prise, ou aperçu d'une image à annotation incrustée. */
public final class ImageConflictException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public ImageConflictException() {
        super("État de l'image", null, false, false);
    }
}
