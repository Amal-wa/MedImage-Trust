package tn.medimagetrust.iam.keys;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.common.log.SafeLog;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/**
 * Clés d'iam dans un magasin <b>PKCS#12</b>, le même fichier que la ressource Elytron
 * {@code /subsystem=elytron/key-store=medimage-iam-keys} (voir {@code scripts/wildfly/iam-keys.cli}) :
 *
 * <ul>
 *   <li>une entrée {@code PrivateKeyEntry} Ed25519 par clé de signature, alias {@code mit-sign-<activation>}
 *       ({@link KeySchedule}) ;</li>
 *   <li>une entrée {@code SecretKeyEntry} AES-256, alias {@value #TOTP_ALIAS}, pour le secret TOTP.</li>
 * </ul>
 *
 * <p>Chemin : propriété système {@value #PATH_PROPERTY}. Mot de passe : variable d'environnement
 * {@value #PASSWORD_ENV}, la même que la {@code credential-reference} de la ressource Elytron ; jamais dans un fichier
 * du dépôt. Le magasin est relu quand il change (rotation par {@code scripts/wildfly/iam-rotate-key.sh}), au plus
 * toutes les {@value #RELOAD_SECONDS} s. Lecture par la JCA ({@code KeyStore.getInstance("PKCS12")}) : le JDK lit
 * les clés Ed25519 d'un PKCS#12 depuis Java 15.</p>
 *
 * <p>Magasin absent, mot de passe absent, aucune clé courante : {@link IllegalStateException} (échec fermé), signalé
 * dans le journal sans aucun détail sur les clés.</p>
 */
@ApplicationScoped
public class KeyStoreSigningKeyProvider implements SigningKeyProvider {

    /** Propriété système : chemin du magasin PKCS#12. */
    public static final String PATH_PROPERTY = "medimage.iam.keystore.path";
    /** Variable d'environnement : mot de passe du magasin. */
    public static final String PASSWORD_ENV = "MEDIMAGE_IAM_KEYSTORE_PASSWORD";
    /** Alias de la clé AES du TOTP. */
    public static final String TOTP_ALIAS = "mit-totp-aes";
    /** Intervalle minimal entre deux contrôles du fichier. */
    static final int RELOAD_SECONDS = 10;

    private record Loaded(FileTime modified, KeySchedule schedule, SecretKey totpKey) {
    }

    private final Function<String, String> properties;
    private final Function<String, String> environment;
    private final Clock clock;
    private volatile Loaded loaded;
    private volatile Instant lastCheck = Instant.EPOCH;

    /** Bean CDI : propriétés système et environnement du processus. */
    public KeyStoreSigningKeyProvider() {
        this(System::getProperty, System::getenv, Clock.systemUTC());
    }

    /** Sources de configuration données (tests). */
    public KeyStoreSigningKeyProvider(Function<String, String> properties, Function<String, String> environment,
                                      Clock clock) {
        this.properties = properties;
        this.environment = environment;
        this.clock = clock;
    }

    @Override
    public SigningKey current(Instant now) {
        KeySchedule.Entry e = load().schedule().current(now)
                .orElseThrow(() -> new IllegalStateException("Aucune clé de signature active"));
        return new SigningKey(e.paserkId(), e.privateKey());
    }

    @Override
    public List<PublicKey> published(Instant now) {
        List<PublicKey> keys = new ArrayList<>();
        for (KeySchedule.Entry e : load().schedule().published(now)) {
            keys.add(e.publicKey());
        }
        return Collections.unmodifiableList(keys);
    }

    @Override
    public SecretKey totpKey() {
        SecretKey k = load().totpKey();
        if (k == null) {
            throw new IllegalStateException("Clé AES du TOTP absente du magasin");
        }
        return k;
    }

    private synchronized Loaded load() {
        Instant now = clock.instant();
        Loaded current = loaded;
        if (current != null && now.isBefore(lastCheck.plusSeconds(RELOAD_SECONDS))) {
            return current;
        }
        lastCheck = now;
        String location = properties.apply(PATH_PROPERTY);
        String password = environment.apply(PASSWORD_ENV);
        if (location == null || location.isBlank() || password == null || password.isEmpty()) {
            loaded = null;
            SafeLog.error("Magasin de clés d'iam non configuré ({0}, {1}) : émission des jetons refusée",
                    PATH_PROPERTY, PASSWORD_ENV);
            throw new IllegalStateException("Magasin de clés non configuré");
        }
        Path path = Path.of(location.strip());
        try {
            FileTime modified = Files.getLastModifiedTime(path);
            if (current != null && current.modified().equals(modified)) {
                return current;
            }
            Loaded fresh = read(path, password.toCharArray(), modified);
            loaded = fresh;
            return fresh;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            loaded = null;
            SafeLog.error("Magasin de clés d'iam illisible : émission des jetons refusée");
            throw new IllegalStateException("Magasin de clés illisible");
        }
    }

    static Loaded read(Path path, char[] password, FileTime modified) throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            ks.load(in, password);
        }
        KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(password);
        List<KeySchedule.Entry> entries = new ArrayList<>();
        SecretKey totp = null;
        try {
            for (String alias : Collections.list(ks.aliases())) {
                Optional<Instant> activation = KeySchedule.activation(alias);
                if (activation.isPresent() && ks.isKeyEntry(alias)) {
                    Key key = ks.getKey(alias, password);
                    Certificate cert = ks.getCertificate(alias);
                    if (key instanceof PrivateKey priv && cert != null && isEd25519(cert.getPublicKey())) {
                        entries.add(new KeySchedule.Entry(null, cert.getPublicKey(), priv, activation.get()));
                    }
                } else if (TOTP_ALIAS.equals(alias)) {
                    KeyStore.Entry entry = ks.getEntry(alias, protection);
                    if (entry instanceof KeyStore.SecretKeyEntry s) {
                        totp = s.getSecretKey();
                    }
                }
            }
        } finally {
            Arrays.fill(password, '\0');
        }
        return new Loaded(modified, new KeySchedule(entries), totp);
    }

    /** Ed25519 seulement (Ed448 a aussi l'algorithme « EdDSA » : il est écarté). */
    private static boolean isEd25519(PublicKey key) {
        return key instanceof java.security.interfaces.EdECKey ec && "Ed25519".equals(ec.getParams().getName());
    }

    /** Durée de vie du cache de {@code jwks.json} chez api, pour les en-têtes de la réponse. */
    public static Duration jwksMaxAge() {
        return KeySchedule.PUBLICATION_LEAD;
    }
}
