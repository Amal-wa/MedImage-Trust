package tn.medimagetrust.crypto;

import org.wildfly.security.credential.SecretKeyCredential;
import org.wildfly.security.credential.store.CredentialStore;
import org.wildfly.security.credential.store.CredentialStoreException;
import org.wildfly.security.credential.store.WildFlyElytronCredentialStoreProvider;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * KEK de production d'un tenant, lues dans un magasin d'identifiants Elytron de type {@value #TYPE} (fichier
 * {@code medimage.keys.store}, propriété du compte de WildFly, mode 600). Une entrée par tenant et par kid, alias
 * {@code kek-<tenant>-<kid>} ; la KEK est la seule clé stockée (les autres sont dérivées, {@code KeyDerivation}).
 *
 * <ul>
 *   <li>Kid actif : le plus grand kid du tenant (la rotation ajoute {@code kid + 1}, les anciens restent pour
 *       vérifier les anciennes copies ; une KEK n'est jamais remplacée ni effacée).</li>
 *   <li>KEK créées par l'outil serveur ({@code scripts/prod/tenant-keys.sh}) avec {@link #creerKek} : tirées par
 *       {@link SecureRandom}, écrites directement dans le magasin, jamais sur une ligne de commande ni dans un
 *       journal. Aucun point d'accès HTTP ne crée ni ne fait tourner une KEK.</li>
 *   <li>Échec fermé : magasin illisible, tenant sans KEK ou kid inconnu lèvent une exception au message fixe, sans
 *       kid, tenant ni octet de clé.</li>
 * </ul>
 * {@link InMemoryKeyProvider} reste réservé aux tests.
 */
public final class ElytronKeyProvider implements KeyProvider {

    /** Type de magasin Elytron (secret-key-credential-store, sans mot de passe : protégé par les droits du fichier). */
    public static final String TYPE = "PropertiesCredentialStore";

    private static final int KEK_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern ALIAS = Pattern.compile(
            "kek-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})-([0-9]{1,5})");

    private final CredentialStore store;
    private final UUID tenant;

    /** KEK du tenant {@code tenant} dans le magasin ouvert {@code store}. */
    public ElytronKeyProvider(CredentialStore store, UUID tenant) {
        this.store = Objects.requireNonNull(store, "store");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
    }

    /**
     * Ouvre le magasin {@code fichier} ; {@code creer} : le crée s'il manque (outil serveur seulement).
     *
     * @throws IllegalStateException magasin illisible ou absent (message fixe)
     */
    public static CredentialStore ouvrir(Path fichier, boolean creer) {
        Objects.requireNonNull(fichier, "fichier");
        try {
            CredentialStore cs = CredentialStore.getInstance(TYPE, WildFlyElytronCredentialStoreProvider.getInstance());
            cs.initialize(Map.of("location", fichier.toAbsolutePath().toString(),
                    "create", Boolean.toString(creer), "modifiable", Boolean.toString(creer)));
            return cs;
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IllegalStateException("Magasin des KEK illisible");
        }
    }

    /** Alias de la KEK du tenant pour ce kid. */
    public static String alias(UUID tenant, int kid) {
        Kid.check(kid);
        return "kek-" + tenant + "-" + kid;
    }

    /**
     * Ajoute une KEK neuve au tenant : kid 1 pour le premier, sinon kid actif + 1 (rotation). Rend le nouveau kid.
     * Le magasin doit être ouvert en écriture ({@link #ouvrir}{@code (fichier, true)}).
     */
    public static int creerKek(CredentialStore store, UUID tenant) {
        int kid = plusGrandKid(store, tenant) + 1;
        Kid.check(kid);
        byte[] octets = new byte[KEK_BYTES];
        RANDOM.nextBytes(octets);
        try {
            String a = alias(tenant, kid);
            if (store.exists(a, SecretKeyCredential.class)) {
                throw new IllegalStateException("KEK déjà présente");
            }
            store.store(a, new SecretKeyCredential(new SecretKeySpec(octets, "AES")));
            store.flush();
        } catch (CredentialStoreException e) {
            throw new IllegalStateException("Magasin des KEK : écriture refusée");
        } finally {
            Arrays.fill(octets, (byte) 0);
        }
        return kid;
    }

    /** Plus grand kid du tenant (kid actif) ; 0 s'il n'en a aucun. */
    public static int plusGrandKid(CredentialStore store, UUID tenant) {
        try {
            int max = 0;
            for (String a : store.getAliases()) {
                Matcher m = ALIAS.matcher(a);
                if (m.matches() && m.group(1).equals(tenant.toString())) {
                    max = Math.max(max, Integer.parseInt(m.group(2)));
                }
            }
            return max;
        } catch (CredentialStoreException | RuntimeException e) {
            throw new IllegalStateException("Magasin des KEK illisible");
        }
    }

    @Override
    public int activeKid() {
        int kid = plusGrandKid(store, tenant);
        if (kid == 0) {
            throw new IllegalStateException("Aucune KEK pour ce tenant");
        }
        return kid;
    }

    @Override
    public SecretKey kek(int kid) {
        try {
            SecretKeyCredential c = store.retrieve(alias(tenant, kid), SecretKeyCredential.class);
            if (c == null) {
                throw new IllegalArgumentException("kid inconnu");
            }
            byte[] octets = c.getSecretKey().getEncoded();
            try {
                if (octets == null || octets.length != KEK_BYTES) {
                    throw new IllegalArgumentException("kid inconnu");
                }
                return new SecretKeySpec(octets, "HKDF-SHA256");
            } finally {
                if (octets != null) {
                    Arrays.fill(octets, (byte) 0);
                }
            }
        } catch (CredentialStoreException | RuntimeException e) {
            throw new IllegalArgumentException("kid inconnu");
        }
    }

    /** N'imprime ni tenant, ni kid, ni octet de clé. */
    @Override
    public String toString() {
        return "ElytronKeyProvider[contenu masqué]";
    }
}
