package tn.medimagetrust.iam.keys;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.common.log.SafeLog;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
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
 *   <li>une entrée {@code SecretKeyEntry} de 256 bits par clé symétrique des jetons {@code v4.local} (code
 *       d'autorisation, jeton de rafraîchissement), alias {@code mit-local-<activation>} ({@link LocalKeySchedule}) ;
 *       seuls ses 32 octets servent (l'algorithme {@code AES} inscrit par keytool n'est qu'une étiquette) ;</li>
 *   <li>une entrée {@code SecretKeyEntry} AES-256, alias {@value #TOTP_ALIAS}, pour le secret TOTP ;</li>
 *   <li>une entrée {@code SecretKeyEntry} de 256 bits, alias {@value #THROTTLE_ALIAS}, clé HMAC-SHA256 des compteurs
 *       de ralentissement ({@code login_throttle}) : adresse IP et identifiant pseudonymisés par clé.</li>
 * </ul>
 *
 * <p>Clé symétrique et clé HMAC absentes d'un magasin créé avant iam sans état : ajoutées par
 * {@code scripts/wildfly/iam-migrate-keys.sh} ({@code iam.cli.MigrateKeyStore}), à l'installation et à chaque
 * déploiement.</p>
 *
 * <p><b>Plusieurs instances.</b> Ce qui est gardé en mémoire (le magasin lu et l'instant du dernier contrôle) n'est
 * qu'un cache de configuration, relu depuis le fichier commun : deux instances qui lisent le même magasin ont les
 * mêmes clés, et aucune n'a d'information que l'autre n'a pas.</p>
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
public class KeyStoreSigningKeyProvider implements SigningKeyProvider, LocalKeyProvider {

    /** Propriété système : chemin du magasin PKCS#12. */
    public static final String PATH_PROPERTY = "medimage.iam.keystore.path";
    /** Variable d'environnement : mot de passe du magasin. */
    public static final String PASSWORD_ENV = "MEDIMAGE_IAM_KEYSTORE_PASSWORD";
    /** Alias de la clé AES du TOTP. */
    public static final String TOTP_ALIAS = "mit-totp-aes";
    /** Alias de la clé HMAC-SHA256 des compteurs de ralentissement. */
    public static final String THROTTLE_ALIAS = "mit-throttle-hmac";
    /** Algorithme de la clé de ralentissement (seuls ses 32 octets comptent, quelle que soit l'étiquette). */
    public static final String THROTTLE_ALGORITHM = "HmacSHA256";
    /** Intervalle minimal entre deux contrôles du fichier. */
    static final int RELOAD_SECONDS = 10;

    private record Loaded(FileTime modified, KeySchedule schedule, LocalKeySchedule local, SecretKey totpKey,
                          SecretKey throttleKey) {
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
    public LocalKey currentLocal(Instant now) {
        return load().local().current(now)
                .orElseThrow(() -> new IllegalStateException("Aucune clé symétrique active"));
    }

    @Override
    public Optional<LocalKey> findLocal(String localKeyId, Instant now) {
        return localKeyId == null ? Optional.empty() : load().local().accepted(localKeyId, now);
    }

    @Override
    public SecretKey totpKey() {
        SecretKey k = load().totpKey();
        if (k == null) {
            throw new IllegalStateException("Clé AES du TOTP absente du magasin");
        }
        return k;
    }

    @Override
    public SecretKey throttleKey() {
        SecretKey k = load().throttleKey();
        if (k == null) {
            throw new IllegalStateException("Clé HMAC de ralentissement absente du magasin");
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
            SafeLog.info("Magasin de clés d'iam chargé : {0} clé(s) de signature, {1} clé(s) symétrique(s)",
                    fresh.schedule().entries().size(), fresh.local().entries().size());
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
        List<LocalKeySchedule.Entry> local = new ArrayList<>();
        SecretKey totp = null;
        SecretKey throttle = null;
        try {
            for (String alias : Collections.list(ks.aliases())) {
                Optional<Instant> activation = KeySchedule.activation(alias);
                Optional<Instant> localActivation = LocalKeySchedule.activation(alias);
                if (localActivation.isPresent()) {
                    KeyStore.Entry entry = ks.getEntry(alias, protection);
                    if (entry instanceof KeyStore.SecretKeyEntry s) {
                        byte[] raw = s.getSecretKey().getEncoded();
                        if (raw != null && raw.length == 32) {
                            local.add(LocalKeySchedule.Entry.of(raw, localActivation.get()));
                        }
                        if (raw != null) {
                            Arrays.fill(raw, (byte) 0);
                        }
                    }
                } else if (activation.isPresent() && ks.isKeyEntry(alias)) {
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
                } else if (THROTTLE_ALIAS.equals(alias)) {
                    KeyStore.Entry entry = ks.getEntry(alias, protection);
                    if (entry instanceof KeyStore.SecretKeyEntry s) {
                        byte[] raw = s.getSecretKey().getEncoded();
                        if (raw != null && raw.length == 32) {
                            throttle = new SecretKeySpec(raw, THROTTLE_ALGORITHM);
                        }
                        if (raw != null) {
                            Arrays.fill(raw, (byte) 0);
                        }
                    }
                }
            }
        } finally {
            Arrays.fill(password, '\0');
        }
        return new Loaded(modified, new KeySchedule(entries), new LocalKeySchedule(local), totp, throttle);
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
