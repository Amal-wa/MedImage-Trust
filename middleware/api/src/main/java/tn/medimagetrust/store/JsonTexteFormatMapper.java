package tn.medimagetrust.store;

import org.hibernate.type.descriptor.WrapperOptions;
import org.hibernate.type.descriptor.java.JavaType;
import org.hibernate.type.format.FormatMapper;

/**
 * Format JSON d'Hibernate pour les unités d'api : une colonne {@code JSONB} est lue et écrite telle quelle, sous forme
 * de texte ({@code String}) ; la base vérifie la forme ({@code CHECK jsonb_typeof}). Même comportement dans WildFly
 * et hors serveur : le fournisseur JSON-B du serveur mettrait le texte entre guillemets. Tout autre type Java est
 * refusé (échec fermé).
 */
public final class JsonTexteFormatMapper implements FormatMapper {

    @Override
    public <T> T fromString(CharSequence charSequence, JavaType<T> javaType, WrapperOptions wrapperOptions) {
        if (javaType.getJavaTypeClass() != String.class) {
            throw new UnsupportedOperationException("Colonne JSON : texte seulement");
        }
        return javaType.getJavaTypeClass().cast(charSequence == null ? null : charSequence.toString());
    }

    @Override
    public <T> String toString(T value, JavaType<T> javaType, WrapperOptions wrapperOptions) {
        if (value != null && !(value instanceof String)) {
            throw new UnsupportedOperationException("Colonne JSON : texte seulement");
        }
        return (String) value;
    }
}
