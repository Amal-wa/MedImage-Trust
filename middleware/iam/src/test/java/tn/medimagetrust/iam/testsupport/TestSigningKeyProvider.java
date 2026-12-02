package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.keys.KeySchedule;
import tn.medimagetrust.iam.keys.SigningKeyProvider;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * {@link SigningKeyProvider} de test (sources de test seulement) : paires Ed25519 et clé AES-256 générées par la JCA
 * à l'exécution, jamais écrites. {@link #addKey} simule une rotation (clé publiée d'abord, active ensuite).
 */
public final class TestSigningKeyProvider implements SigningKeyProvider {

    private final List<KeySchedule.Entry> entries = new ArrayList<>();
    private final SecretKey totpKey;

    public TestSigningKeyProvider(Instant firstActivation) {
        try {
            KeyGenerator aes = KeyGenerator.getInstance("AES");
            aes.init(256);
            this.totpKey = aes.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        addKey(firstActivation);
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
}
