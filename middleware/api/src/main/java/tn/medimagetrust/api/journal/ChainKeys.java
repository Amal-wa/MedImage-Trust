package tn.medimagetrust.api.journal;

import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.PlatformKeyProvider;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.audit.CryptoLogKeyProvider;
import tn.medimagetrust.audit.LogKeyProvider;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.Ed25519;

import java.security.PublicKey;
import java.util.Optional;
import java.util.UUID;

/**
 * Clé d'ancrage d'une chaîne d'audit : celle de l'établissement s'il a un kid actif, sinon celle de la plateforme.
 *
 * <p>La clé de la plateforme donne une paire <b>par chaîne</b>, dérivée avec l'identifiant de la chaîne : l'ancrage d'une
 * chaîne ne vaut jamais pour une autre. Un ancrage se vérifie avec le kid qu'il porte : il reste valide quand l'établissement
 * reçoit ensuite sa propre clé.</p>
 *
 * <p>Clé active enregistrée mais absente du magasin : l'ancrage échoue. La clé de la plateforme ne masque pas une panne.</p>
 */
final class ChainKeys implements LogKeyProvider {

    private final UUID chain;
    private final LogKeyProvider own;
    private final PlatformKeyProvider platform;
    private final CryptoService platformCrypto;
    private final boolean hasOwn;

    ChainKeys(DataSessions sessions, UUID chain, KekStore keks) {
        this.chain = chain;
        this.own = new CryptoLogKeyProvider(new CryptoService(new TenantKeyProvider(sessions, chain, keks)));
        this.platform = new PlatformKeyProvider(sessions, keks);
        this.platformCrypto = new CryptoService(platform);
        this.hasOwn = sessions.inTransaction(chain, s -> new KeyRepository_(s).activeKek()).isPresent();
    }

    /** @throws tn.medimagetrust.api.keys.ServiceNotConfiguredException ni clé d'établissement, ni clé de plateforme */
    @Override
    public int activeKid() {
        return hasOwn ? own.activeKid() : platform.activeKid();
    }

    @Override
    public byte[] sign(byte[] message) {
        return hasOwn ? own.sign(message)
                : Ed25519.sign(platformCrypto.chainKeyPair(activeKid(), chain).getPrivate(), message);
    }

    @Override
    public Optional<PublicKey> publicKey(int kid) {
        return platform.knows(kid) ? Optional.of(platformCrypto.chainKeyPair(kid, chain).getPublic()) : own.publicKey(kid);
    }
}
