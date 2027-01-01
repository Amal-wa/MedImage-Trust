package tn.medimagetrust.api.images;

/** La politique de l'établissement exige une autre personne que celle qui a importé l'image (409). */
public final class SecondPersonException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    SecondPersonException() {
        super("Validation par une autre personne exigée", null, false, false);
    }
}
