package tn.medimagetrust.iam.throttle;

import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Adresse du client pour le ralentissement par IP : l'adresse de la <b>connexion</b>, jamais un en-tête choisi par
 * le client. {@code X-Forwarded-For} n'est lu que si la connexion vient d'un mandataire de confiance déclaré
 * explicitement (propriété {@code medimage.iam.trusted-proxies}, vide par défaut) : on retient alors l'adresse la
 * plus à droite qui n'est pas elle-même un mandataire de confiance.
 */
public final class ClientAddress {

    /** Adresse d'un appel sans connexion (tests sans serveur). */
    public static final String UNKNOWN = "inconnue";

    /** Adresse IPv4 ou IPv6 en notation texte (contrôle de forme, pas de résolution DNS). */
    private static final Pattern IP = Pattern.compile("[0-9A-Fa-f:.]{2,45}");

    private ClientAddress() {
    }

    /**
     * @param remoteAddress  adresse de la connexion (servlet {@code getRemoteAddr})
     * @param forwardedFor   valeurs de {@code X-Forwarded-For} (peut être null)
     * @param trustedProxies mandataires de confiance (vide : en-tête ignoré)
     * @return l'adresse retenue ; {@code "inconnue"} si la connexion n'a pas d'adresse lisible (toutes ces requêtes
     *         partagent alors le même compteur : échec fermé)
     */
    public static String resolve(String remoteAddress, List<String> forwardedFor, Set<String> trustedProxies) {
        String remote = remoteAddress != null && IP.matcher(remoteAddress).matches() ? remoteAddress : UNKNOWN;
        if (forwardedFor == null || forwardedFor.isEmpty() || trustedProxies.isEmpty()
                || !trustedProxies.contains(remote)) {
            return remote;
        }
        String[] hops = String.join(",", forwardedFor).split(",");
        for (int i = hops.length - 1; i >= 0; i--) {
            String hop = hops[i].strip();
            if (!IP.matcher(hop).matches()) {
                return remote; // chaîne mal formée : on ne la croit pas
            }
            if (!trustedProxies.contains(hop)) {
                return hop;
            }
        }
        return remote;
    }
}
