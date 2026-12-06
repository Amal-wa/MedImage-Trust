package tn.medimagetrust.audit;

import tn.medimagetrust.common.audit.AuditChainFormat;

/**
 * Chaînage SHA-256 du journal (SEC09), par le format unique {@link AuditChainFormat} de core (règle ArchUnit 4 :
 * {@code audit} ne dépend que de {@code crypto} et de {@code common.audit}).
 *
 * <pre>
 * canonique(seq, e) = JCS (RFC 8785) du JSON à schéma fixe {actor, corr, digest, resource, result, seq, ts, type}
 * entry_hash        = SHA-256( "MIT-LOG-v1" ‖ 0x00 ‖ prev_hash(32) ‖ canonique )
 * prev_hash(1)      = genèse de la chaîne : AuditChainFormat.genesis(tenant), une chaîne par tenant ;
 *                     32 octets à zéro pour la chaîne historique d'un tenant unique
 * </pre>
 *
 * L'étiquette de domaine MIT-LOG-v1 (§8.2, SEC-K03) sépare ce condensat de tout autre usage de SHA-256.
 * Le numéro de séquence est dans la partie hachée : réordonner ou supprimer une ligne casse la chaîne.
 */
public final class AuditChain {

    /** Étiquette de domaine du journal (§8.2), aussi utilisée par les ancrages ({@link Anchor}). */
    static final byte[] LABEL = AuditChainFormat.label();
    /**
     * prev_hash de la première entrée de la chaîne historique d'un tenant unique ; une chaîne de tenant part de
     * {@link AuditStore#genesis()}.
     */
    public static final byte[] GENESIS = new byte[32];

    private AuditChain() {
    }

    /** Entrée du format commun pour un événement d'api (valeurs déjà validées par {@link AuditEvent}). */
    static AuditChainFormat.Entry entry(long seq, AuditEvent e) {
        return new AuditChainFormat.Entry(seq, e.timestamp().toEpochMilli(), e.type().name(), e.actor(),
                e.resource(), e.result().name(), e.correlationId(), e.digestHex());
    }

    /** Forme canonique d'une entrée. */
    public static byte[] canonical(long seq, AuditEvent e) {
        return AuditChainFormat.canonical(entry(seq, e));
    }

    /** entry_hash = SHA-256(MIT-LOG-v1 ‖ 0x00 ‖ prev ‖ canonique). */
    public static byte[] hash(byte[] prevHash, byte[] canonical) {
        return AuditChainFormat.entryHash(prevHash, canonical);
    }

    /** Construit l'entrée de séquence {@code seq} chaînée à {@code prevHash}. */
    public static AuditEntry build(long seq, AuditEvent event, byte[] prevHash) {
        return new AuditEntry(seq, event, prevHash, hash(prevHash, canonical(seq, event)));
    }
}
