package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.keys.KeySchedule;
import tn.medimagetrust.iam.keys.LocalKeyProvider;
import tn.medimagetrust.iam.keys.LocalKeySchedule;
import tn.medimagetrust.iam.keys.SigningKeyProvider;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * {@link SigningKeyProvider} de test (sources de test seulement) : paires Ed25519 et clé AES-256 générées par la JCA
 * à l'exécution, jamais écrites. {@link #addKey} simule une rotation (clé publiée d'abord, active ensuite). Clés
 * symétriques des codes et jetons de rafraîchissement ({@link LocalKeyProvider}) : 32 octets de {@link SecureRandom},
 * même calendrier que le magasin de production ({@link LocalKeySchedule}) ; {@link #addLocalKey} simule une rotation.
 * Deux instances d'iam qui partagent ce fournisseur partagent donc les mêmes clés, comme deux serveurs qui lisent le
 * même magasin.
 */
public final class TestSigningKeyProvider implements SigningKeyProvider, LocalKeyProvider {

    private final List<KeySchedule.Entry> entries = new ArrayList<>();
    private final List<LocalKeySchedule.Entry> localEntries = new ArrayList<>();
    private final SecureRandom random = new SecureRandom();
    private final SecretKey totpKey;
    private final SecretKey throttleKey;

    public TestSigningKeyProvider(Instant firstActivation) {
        try {
            KeyGenerator aes = KeyGenerator.getInstance("AES");
            aes.init(256);
            this.totpKey = aes.generateKey();
            KeyGenerator hmac = KeyGenerator.getInstance("HmacSHA256");
            hmac.init(256);
            this.throttleKey = hmac.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        addKey(firstActivation);
        addLocalKey(firstActivation);
    }

    /** Ajoute une clé symétrique de 256 bits, active à partir de {@code activation} ; renvoie son identifiant. */
    public synchronized String addLocalKey(Instant activation) {
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        LocalKeySchedule.Entry e = LocalKeySchedule.Entry.of(raw, activation);
        java.util.Arrays.fill(raw, (byte) 0);
        localEntries.add(e);
        return e.key().localKeyId();
    }

    private synchronized LocalKeySchedule localSchedule() {
        return new LocalKeySchedule(localEntries);
    }

    @Override
    public LocalKey currentLocal(Instant now) {
        return localSchedule().current(now).orElseThrow(() -> new IllegalStateException("aucune clé symétrique"));
    }

    @Override
    public Optional<LocalKey> findLocal(String localKeyId, Instant now) {
        return localKeyId == null ? Optional.empty() : localSchedule().accepted(localKeyId, now);
    }

    /** Ajoute une clé active à partir de {@code activation} ; renvoie sa clé publique. */
    public PublicKey addKey(Instant activation) {
        return addKey(newPair(), activation);
    }

    /** Ajoute la paire donnée, active à partir de {@code activation}. */
    public synchronized PublicKey addKey(KeyPair kp, Instant activation) {
        entries.add(new KeySchedule.Entry(null, kp.getPublic(), kp.getPrivate(), activation));
        return kp.getPublic();
    }

    /** Nouvelle paire Ed25519 (JCA). */
    public static KeyPair newPair() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private synchronized KeySchedule schedule() {
        return new KeySchedule(entries);
    }

    @Override
    public SigningKey current(Instant now) {
        KeySchedule.Entry e = schedule().current(now).orElseThrow(() -> new IllegalStateException("aucune clé"));
        return new SigningKey(e.paserkId(), e.privateKey());
    }

    @Override
    public List<PublicKey> published(Instant now) {
        return schedule().published(now).stream().map(KeySchedule.Entry::publicKey).toList();
    }

    @Override
    public SecretKey totpKey() {
        return totpKey;
    }

    @Override
    public SecretKey throttleKey() {
        return throttleKey;
    }
}
