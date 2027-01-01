package tn.medimagetrust.api.rest;

import jakarta.json.JsonObject;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.token.StrictJson;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.UUID;
import java.util.regex.Pattern;

/** Entrées communes des ressources métier : principal, identifiant de chemin, curseur, taille de page, filtres et petits corps JSON. */
final class Requests {

    private static final Pattern SIZE = Pattern.compile("[1-9][0-9]{0,2}");

    /** Un numéro d'entrée tient dans un entier exact de JavaScript. */
    private static final Pattern ENTRY = Pattern.compile("[1-9][0-9]{0,15}");
    private static final Pattern KID = Pattern.compile("[1-9][0-9]{0,4}");
    private static final Pattern CORRELATION = Pattern.compile(AuditEvent.CORRELATION_REGEX);
    private static final int MAX_SMALL_BODY_BYTES = 1_024;
    /** Date plus tardive que toute entrée. */
    static final Instant LATEST = Instant.parse("9999-01-01T00:00:00Z");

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

    /** Paramètre {@code curseur} du journal, un numéro d'entrée ; absent : première page ; toute autre forme : 400. */
    static long entry(String cursor) {
        if (cursor == null) {
            return JournalSearch.START;
        }
        if (!ENTRY.matcher(cursor).matches()) {
            throw new BadRequestException();
        }
        return Long.parseLong(cursor);
    }

    /** Numéro d'entrée d'un chemin ; toute autre forme : même 404 qu'une entrée inexistante. */
    static long entryId(String text) {
        if (!ENTRY.matcher(text).matches()) {
            throw new NotFoundException();
        }
        return Long.parseLong(text);
    }

    /** Valeur d'une liste fermée ; absente : {@code null} ; toute autre : 400. */
    static <E extends Enum<E>> E constant(Class<E> type, String name) {
        if (name == null) {
            return null;
        }
        try {
            return Enum.valueOf(type, name);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException();
        }
    }

    /** Date ISO 8601 en UTC, entre 1970 et {@link #LATEST} ; absente : {@code otherwise} ; toute autre forme : 400. */
    static Instant instant(String text, Instant otherwise) {
        if (text == null) {
            return otherwise;
        }
        try {
            Instant at = Instant.parse(text);
            if (at.isBefore(Instant.EPOCH) || at.isAfter(LATEST)) {
                throw new BadRequestException();
            }
            return at;
        } catch (DateTimeParseException e) {
            throw new BadRequestException();
        }
    }

    /** Identifiant de corrélation ; absent : {@code null} ; toute autre forme : 400. */
    static String correlation(String text) {
        if (text != null && !CORRELATION.matcher(text).matches()) {
            throw new BadRequestException();
        }
        return text;
    }

    /** Numéro de clé d'un chemin ; toute autre forme : même 404 qu'un kid inconnu. */
    static int kid(String text) {
        if (!KID.matcher(text).matches() || Integer.parseInt(text) > 65_535) {
            throw new NotFoundException();
        }
        return Integer.parseInt(text);
    }

    /** Corps JSON à un seul champ texte, {@code name} ; toute autre forme : 400. */
    static String onlyString(InputStream body, String name) {
        try {
            JsonObject json = StrictJson.object(body == null ? null : body.readNBytes(MAX_SMALL_BODY_BYTES + 1),
                    MAX_SMALL_BODY_BYTES);
            if (json.size() != 1) {
                throw new BadRequestException();
            }
            return StrictJson.string(json, name);
        } catch (IOException | IllegalArgumentException e) {
            throw new BadRequestException();
        }
    }
}
