package tn.medimagetrust.api.rest;

import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.util.UUID;
import java.util.regex.Pattern;

/** Entrées communes des ressources métier : principal, identifiant de chemin, curseur et taille de page. */
final class Requests {

    private static final Pattern SIZE = Pattern.compile("[1-9][0-9]{0,2}");

    private Requests() {
    }

    static MedImagePrincipal principal(SecurityContext sc) {
        if (sc.getUserPrincipal() instanceof MedImagePrincipal principal) {
            return principal;
        }
        throw new NotAuthorizedException("Bearer");
    }

    /** Identifiant de chemin ; toute autre forme : même 404 qu'une ressource inexistante. */
    static UUID id(String text) {
        try {
            return uuid(text);
        } catch (IllegalArgumentException e) {
            throw new NotFoundException();
        }
    }

    /** @throws IllegalArgumentException autre forme que la forme canonique minuscule */
    static UUID uuid(String text) {
        UUID id = UUID.fromString(text);
        if (!id.toString().equals(text)) {
            throw new IllegalArgumentException("Identifiant invalide");
        }
        return id;
    }

    /** Paramètre {@code curseur} ; absent : première page ; toute autre forme : 400. */
    static Page.Position position(String cursor) {
        if (cursor == null) {
            return Page.Position.START;
        }
        try {
            return Page.Position.of(cursor);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException();
        }
    }

    /** Paramètre {@code taille} ; absent : {@value Page#DEFAULT_SIZE} ; hors de 1 à {@value Page#MAX_SIZE} : 400. */
    static int size(String size) {
        if (size == null) {
            return Page.DEFAULT_SIZE;
        }
        if (!SIZE.matcher(size).matches() || Integer.parseInt(size) > Page.MAX_SIZE) {
            throw new BadRequestException();
        }
        return Integer.parseInt(size);
    }
}
