package tn.medimagetrust.iam.rest;

import jakarta.json.JsonObject;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.iam.store.FailureOrigin;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;

import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Entrées JSON des ressources d'iam : corps borné, champs connus seulement, identifiants canoniques. */
final class Bodies {

    private Bodies() {
    }

    /**
     * Objet JSON strict d'au plus {@code max} octets, sans autre champ que {@code fields}.
     *
     * @throws IllegalArgumentException corps absent, trop long, mal formé, ou champ inconnu
     */
    static JsonObject json(InputStream body, int max, Set<String> fields) {
        byte[] bytes;
        try {
            bytes = body == null ? new byte[0] : body.readNBytes(max + 1);
        } catch (IOException e) {
            throw new IllegalArgumentException("Corps illisible");
        }
        JsonObject o = StrictJson.object(bytes, max);
        if (!fields.containsAll(o.keySet())) {
            throw new IllegalArgumentException("Champ inconnu");
        }
        return o;
    }

    /** Trace d'un 503 : origine technique seulement, jamais les messages ({@link FailureOrigin}). */
    static void logFailure(String what, RuntimeException failure) {
        SafeLog.error("{0} : opération impossible ({1})", what, failure instanceof RepositoryIamStore.IamStoreException s
                ? s.origin() : FailureOrigin.of(failure));
    }

    /** Identifiant sous sa forme canonique minuscule, ou vide. */
    static Optional<UUID> uuid(String text) {
        try {
            UUID id = UUID.fromString(text);
            return id.toString().equals(text) ? Optional.of(id) : Optional.empty();
        } catch (IllegalArgumentException | NullPointerException e) {
            return Optional.empty();
        }
    }
}
