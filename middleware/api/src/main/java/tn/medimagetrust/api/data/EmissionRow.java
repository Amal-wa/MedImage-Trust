package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Copie émise. Ajout seul ; les paramètres techniques sont tous absents d'une copie dégradée. */
@Entity(name = "Emission")
@Table(name = "emission")
public class EmissionRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "id", nullable = false)
    public UUID id;

    @Column(name = "image_id", nullable = false)
    public UUID imageId;

    @Column(name = "recipient_id", nullable = false)
    public UUID recipientId;

    @Column(name = "protocol_id")
    public UUID protocolId;

    @Column(name = "flow", nullable = false)
    public String flow;

    @Column(name = "degraded", nullable = false)
    public boolean degraded;

    @Column(name = "status", nullable = false, insertable = false, updatable = false)
    public String status;

    /** Motif d'une copie non marquée qui exige le réglage de l'établissement ; absent de toute autre copie. */
    @Column(name = "unmarked_reason")
    public String unmarkedReason;

    /** Attestation du demandeur : aucun identifiant incrusté (recherche, SEC-M05), ou aucun texte visible (copie non marquée, RM05). */
    @Column(name = "burned_text_attested", nullable = false)
    public boolean burnedTextAttested;

    @Column(name = "requested_by", nullable = false)
    public UUID requestedBy;

    @Column(name = "issued_at", nullable = false, insertable = false, updatable = false)
    public Instant issuedAt;

    @Column(name = "file_id", nullable = false)
    public UUID fileId;

    @Column(name = "kek_kid", nullable = false)
    public int kekKid;

    @Column(name = "copy_sha256", nullable = false)
    public byte[] copySha256;

    @Column(name = "copy_uid_sha256", nullable = false)
    public byte[] copyUidSha256;

    @Column(name = "signing_kid")
    public Integer signingKid;

    @Column(name = "proof_sha256")
    public byte[] proofSha256;

    @Column(name = "f_commit")
    public byte[] fCommit;

    @Column(name = "token_version")
    public Short tokenVersion;

    @Column(name = "profile_version")
    public Short profileVersion;

    @Column(name = "effective_bits")
    public Short effectiveBits;

    @Column(name = "qim_delta")
    public Integer qimDelta;

    @Column(name = "bits_stored")
    public Short bitsStored;

    @Column(name = "pixel_representation")
    public Short pixelRepresentation;

    @Column(name = "signed_output")
    public Boolean signedOutput;
}
