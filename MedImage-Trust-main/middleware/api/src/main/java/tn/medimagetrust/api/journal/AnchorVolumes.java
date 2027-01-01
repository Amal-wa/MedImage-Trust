package tn.medimagetrust.api.journal;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.audit.AnchorStore;
import tn.medimagetrust.audit.FileAnchorStore;

import java.nio.file.Path;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;

/**
 * Ancrages du journal, hors de la base : un dossier par établissement, sur deux volumes.
 *
 * <ul>
 *   <li>Volume principal : {@code <données>/anchors/<établissement>}.</li>
 *   <li>Copie : {@code <{@value #COPY_PROPERTY}>/<établissement>}, à placer sur un autre disque ; sans cette propriété,
 *       {@code <données>/anchors-copy/<établissement>}. La sauvegarde quotidienne du serveur copie les deux.</li>
 * </ul>
 *
 * <p>Un ancrage est lié à son établissement par sa signature : la clé d'un autre ne la vérifie pas.</p>
 */
@ApplicationScoped
public class AnchorVolumes {

    /** Propriété système facultative : racine de la copie, sur un autre disque. */
    public static final String COPY_PROPERTY = "medimage.anchors.copy.path";

    private final Function<String, String> properties;

    @Inject
    EncryptedFileStore files;

    /** Bean CDI : propriétés système. */
    public AnchorVolumes() {
        this.properties = System::getProperty;
    }

    /** Sources données (outil, tests). */
    public AnchorVolumes(EncryptedFileStore files, Function<String, String> properties) {
        this.files = Objects.requireNonNull(files, "fichiers");
        this.properties = Objects.requireNonNull(properties, "propriétés");
    }

    /** @throws IllegalStateException volume absent ou refusé */
    public AnchorStore primary(UUID tenant) {
        return store(files.directory("anchors"), tenant);
    }

    /** @throws IllegalStateException volume absent ou refusé */
    public AnchorStore copy(UUID tenant) {
        String configured = properties.apply(COPY_PROPERTY);
        if (configured == null || configured.isBlank()) {
            return store(files.directory("anchors-copy"), tenant);
        }
        Path root = Path.of(configured);
        if (!root.isAbsolute()) {
            throw new IllegalStateException("Copie des ancrages refusée : chemin absolu attendu");
        }
        return store(EncryptedFileStore.ownerOnly(root), tenant);
    }

    private static AnchorStore store(Path root, UUID tenant) {
        return new FileAnchorStore(EncryptedFileStore.ownerOnly(root.resolve(tenant.toString())));
    }
}
