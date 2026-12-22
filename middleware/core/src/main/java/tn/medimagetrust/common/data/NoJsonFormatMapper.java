package tn.medimagetrust.common.data;

import org.hibernate.type.descriptor.WrapperOptions;
import org.hibernate.type.descriptor.java.JavaType;
import org.hibernate.type.format.FormatMapper;

/**
 * Format JSON d'Hibernate pour l'amorçage hors serveur ({@link LocalPersistence}) : aucune entité n'a de colonne JSON.
 * Sans ce réglage, Hibernate cherche un fournisseur JSON-B (présent dans WildFly, absent de l'outil CLI et des tests)
 * et refuse de démarrer. Tout usage lève une exception (échec fermé).
 */
public final class NoJsonFormatMapper implements FormatMapper {

    @Override
    public <T> T fromString(CharSequence charSequence, JavaType<T> javaType, WrapperOptions wrapperOptions) {
        throw new UnsupportedOperationException("Aucune colonne JSON dans les entités");
    }

    @Override
    public <T> String toString(T value, JavaType<T> javaType, WrapperOptions wrapperOptions) {
        throw new UnsupportedOperationException("Aucune colonne JSON dans les entités");
    }
}
