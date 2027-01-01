package tn.medimagetrust.api.keys;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.KeyRepository;
import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.api.data.SigningKeyRow;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException.Missing;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Registre des clés d'un établissement (CU17, SEC-K05) : liste, nouvelle clé, rotation, révocation.
 *
 * <p><b>Aucune clé n'est reçue.</b> Une clé de signature est dérivée d'une KEK tirée par le serveur ; une clé publique
 * envoyée par un client ne correspondrait à aucune KEK et ferait accepter les preuves d'un inconnu.</p>
 *
 * <p><b>Ordre d'une rotation</b> : kid réservé et inscrit au journal, KEK posée dans le magasin, puis kid activé en base.
 * Une panne en chemin laisse l'ancien kid actif. Un kid actif a donc toujours sa KEK.</p>
 *
 * <p><b>Révocation</b> : les deux clés du kid, tout de suite et pour toujours. Si le kid était actif, l'import et
 * l'émission s'arrêtent (503) jusqu'à la création d'une nouvelle clé. Les anciens fichiers restent lisibles.</p>
 */
@ApplicationScoped
public class KeyRegistryService {

    /** Refus d'une nouvelle clé ou d'une révocation ; rien n'est changé. */
    public static final class KeyConflictException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public KeyConflictException() {
            super("État du registre incompatible", null, false, false);
        }
    }

    /** Trop de nouvelles clés en 24 h. */
    public static final class KeyLimitException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public KeyLimitException() {
            super("Trop de nouvelles clés", null, false, false);
        }
    }

    /** Clés publiques d'un établissement et son nom. */
    public record Registry(String label, List<SigningKeyRow> keys) {
    }

    private final DataSessions given;

    @Inject
    ApiPersistence persistence;
    @Inject
    KekStore store;

    /** Bean CDI. */
    public KeyRegistryService() {
        this.given = null;
    }

    /** Dépendances données (tests). */
    public KeyRegistryService(DataSessions sessions, KekStore store) {
        this.given = Objects.requireNonNull(sessions, "sessions");
        this.store = Objects.requireNonNull(store, "magasin");
    }

    /** Clés publiques de l'établissement ; aucune s'il n'est pas déclaré. */
    public Registry list(MedImagePrincipal who) {
        return sessions().inTransaction(who.tid(), s -> {
            KeyRepository keys = new KeyRepository_(s);
            return new Registry(keys.issuer(who.tid()).map(i -> i.label).orElse(""), keys.signingKeys());
        });
    }

    /** Vrai si ce kid est au registre de l'établissement. */
    public boolean known(MedImagePrincipal who, int kid) {
        return list(who).keys().stream().anyMatch(k -> k.kid == kid);
    }

    /**
     * Crée une clé et l'active.
     *
     * @param replaces kid actif à remplacer ; vide : première clé, ou clé suivante après une révocation
     * @return nouveau kid
     * @throws KeyConflictException          {@code replaces} n'est pas le kid actif, ou un kid est déjà actif
     * @throws KeyLimitException             trop de nouvelles clés en 24 h
     * @throws ServiceNotConfiguredException établissement sans numéro d'émetteur
     */
    public int create(MedImagePrincipal who, Optional<Integer> replaces) {
        String corr = Correlation.current();
        KeyRepository.Reservation reserved = sessions().inTransaction(who.tid(),
                s -> new KeyRepository_(s).reserve(replaces.orElse(null), who.sub(), corr));
        int kid = switch (reserved.outcome()) {
            case "ok" -> reserved.kid();
            case "conflit" -> throw new KeyConflictException();
            case "limite" -> throw new KeyLimitException();
            case "non_declare" -> throw new ServiceNotConfiguredException(Missing.ISSUER);
            default -> throw new IllegalStateException("Réservation de kid : réponse inattendue");
        };
        NewKek created = NewKek.generate(kid);
        store.add(Map.of(kid, created.kek()));
        if (!sessions().inTransaction(who.tid(),
                s -> new KeyRepository_(s).activate(kid, created.signature(), created.anchor(), who.sub(), corr))) {
            throw new KeyConflictException();
        }
        SafeLog.warn("Nouvelle KEK, kid {0} : exporter les KEK (api-admin.sh key-export)", kid);
        return kid;
    }

    /**
     * Révoque un kid ; faux s'il n'est pas au registre de l'établissement.
     *
     * @throws KeyConflictException kid déjà révoqué
     */
    public boolean revoke(MedImagePrincipal who, int kid, RevocationReason reason) {
        String outcome = sessions().inTransaction(who.tid(),
                s -> new KeyRepository_(s).revoke(kid, reason.code(), who.sub(), Correlation.current()));
        return switch (outcome) {
            case "ok" -> {
                SafeLog.warn("Clé révoquée, kid {0}", kid);
                yield true;
            }
            case "absente" -> false;
            case "deja_revoquee" -> throw new KeyConflictException();
            default -> throw new IllegalStateException("Révocation : réponse inattendue");
        };
    }

    private DataSessions sessions() {
        return given != null ? given : persistence.sessions();
    }
}
