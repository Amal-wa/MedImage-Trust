package tn.medimagetrust.audit;

import tn.medimagetrust.common.audit.AuditChainFormat;

import java.util.List;
import java.util.Optional;

/**
 * Stockage du journal : INSERT seul (SEC09). Aucune méthode de modification ni de suppression ici ;
 * la purge de rétention est dans {@link AuditPurgeStore}, réservée au service d'audit.
 *
 * <p>Implémentation PostgreSQL attendue : rôle applicatif avec le seul droit INSERT/SELECT,
 * {@code seq} en clé primaire (l'unicité fait échouer les écritures concurrentes -> {@link AuditConflictException}).
 *
 * <p><b>Une chaîne par tenant.</b> Un magasin porte la chaîne d'un seul tenant (établissement) : séquence et
 * {@code prev_hash} sont propres au tenant. En PostgreSQL : clé primaire {@code (tenant_id, seq)}, sécurité au niveau
 * des lignes ({@code api/db/migration/V2__audit_log_multi_tenant.sql}). La première entrée d'une chaîne a pour
 * {@code prev_hash} la {@link #genesis() genèse} du magasin.</p>
 */
public interface AuditStore {

    /**
     * Ajoute une entrée de façon atomique. Doit refuser (AuditConflictException) si
     * {@code entry.seq() != tête.seq() + 1} ou si {@code entry.prevHash()} n'est pas le condensat de la tête.
     */
    void append(AuditEntry entry);

    /** Essais de {@link #appendNext} quand un autre écrivain passe avant. */
    int MAX_ATTEMPTS = 3;

    /**
     * Ajoute {@code event} à la suite de la tête et renvoie l'entrée écrite. Par défaut : lecture de la tête, puis
     * {@link #append}, {@value #MAX_ATTEMPTS} fois au plus en cas de conflit. Un magasin qui sait verrouiller sa chaîne
     * fait les deux dans la même transaction.
     *
     * @throws AuditException l'entrée n'a pas été écrite : l'appelant refuse l'opération
     */
    default AuditEntry appendNext(AuditEvent event) {
        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            Optional<AuditEntry> head = head();
            long seq = head.map(h -> h.seq() + 1).orElse(1L);
            byte[] prev = head.map(AuditEntry::entryHash).orElseGet(this::genesis);
            AuditEntry entry = AuditChain.build(seq, event, prev);
            try {
                append(entry);
                return entry;
            } catch (AuditConflictException conflict) {
                // un autre nœud a écrit entre-temps : relire la tête et recommencer
            }
        }
        throw new AuditException("Journal indisponible : conflits d'écriture répétés");
    }

    /**
     * {@code prev_hash} de la première entrée de cette chaîne : {@link AuditChainFormat#genesis(java.util.UUID)} pour
     * la chaîne d'un tenant ; 32 octets à zéro ({@link AuditChain#GENESIS}) pour la chaîne historique d'un tenant
     * unique (lignes écrites avant le passage au multi-tenant).
     */
    default byte[] genesis() {
        return AuditChain.GENESIS.clone();
    }

    Optional<AuditEntry> head();

    /** Plus ancienne entrée conservée (supérieure à 1 après une purge). */
    Optional<AuditEntry> first();

    Optional<AuditEntry> get(long seq);

    /** Entrées présentes dont la séquence est dans [fromSeq, toSeq], par ordre croissant. */
    List<AuditEntry> range(long fromSeq, long toSeq);
}
