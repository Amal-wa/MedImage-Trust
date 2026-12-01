package tn.medimagetrust.common.security;

import jakarta.enterprise.inject.Instance;

import java.util.Optional;
import java.util.function.Supplier;

/** Accès aux implémentations fournies par le WAR : vide si aucune (ou plusieurs) n'est disponible. */
final class Beans {

    private Beans() {
    }

    /** Fournisseur paresseux d'une implémentation unique, lue à chaque appel dans {@code instance}. */
    static <T> Supplier<Optional<T>> single(Supplier<Instance<T>> instance) {
        return () -> {
            try {
                Instance<T> i = instance.get();
                return i != null && i.isResolvable() ? Optional.of(i.get()) : Optional.empty();
            } catch (RuntimeException e) {
                return Optional.empty();
            }
        };
    }
}
