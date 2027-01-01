package tn.medimagetrust.common.error;

import java.util.regex.Pattern;

/**
 * Corps d'erreur RFC 9457 (Problem Details), type de média {@value #MEDIA_TYPE}.
 *
 * <p>Seuls des champs fixés par le code y figurent : {@code type} vaut {@code about:blank} ou une URN fixe
 * {@code urn:medimage:problem:…}, {@code title} est un titre générique par statut. Jamais de message d'exception,
 * de trace, de nom de classe, de SQL, de chemin, de nom d'hôte.</p>
 *
 * @param type          {@code about:blank} ou {@code urn:medimage:problem:…}
 * @param title         titre générique
 * @param status        statut HTTP
 * @param instance      URI de l'occurrence (null : absent)
 * @param correlationId identifiant de corrélation (extension), ou null
 */
public record Problem(String type, String title, int status, String instance, String correlationId) {

    /** Type de média des réponses d'erreur. */
    public static final String MEDIA_TYPE = "application/problem+json";

    /** Type par défaut. */
    public static final String ABOUT_BLANK = "about:blank";

    private static final Pattern TYPE = Pattern.compile("about:blank|urn:medimage:problem:[a-z0-9-]{1,64}");

    public Problem {
        if (type == null || !TYPE.matcher(type).matches()) {
            throw new IllegalArgumentException("Type de problème invalide");
        }
        if (title == null || status < 400 || status > 599) {
            throw new IllegalArgumentException("Problème invalide");
        }
    }

    /** JSON compact. */
    public String toJson() {
        StringBuilder out = new StringBuilder(128);
        out.append("{\"type\":").append(JsonText.quote(type))
                .append(",\"title\":").append(JsonText.quote(title))
                .append(",\"status\":").append(status);
        if (instance != null) {
            out.append(",\"instance\":").append(JsonText.quote(instance));
        }
        if (correlationId != null) {
            out.append(",\"correlationId\":").append(JsonText.quote(correlationId));
        }
        return out.append('}').toString();
    }
}
