package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Image importée : identifiants techniques, empreinte et dimensions ; l'original chiffré est hors base. */
@Entity(name = "Image")
@Table(name = "image")
public class ImageRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "id", nullable = false)
    public UUID id;

    @Column(name = "case_ref", nullable = false)
    public UUID caseRef;

    @Column(name = "file_id", nullable = false)
    public UUID fileId;

    @Column(name = "kek_kid", nullable = false)
    public int kekKid;

    @Column(name = "sha256", nullable = false)
    public byte[] sha256;

    @Column(name = "size_bytes", nullable = false)
    public long sizeBytes;

    @Column(name = "modality", nullable = false)
    public String modality;

    @Column(name = "pixel_rows", nullable = false)
    public int pixelRows;

    @Column(name = "pixel_cols", nullable = false)
    public int pixelCols;

    @Column(name = "bits_stored", nullable = false)
    public short bitsStored;

    @Column(name = "pixel_representation", nullable = false)
    public short pixelRepresentation;

    @Column(name = "state", nullable = false)
    public String state;

    @Column(name = "not_markable_reason")
    public String notMarkableReason;

    @Column(name = "roni_mask_sha256", insertable = false)
    public byte[] roniMaskSha256;

    @Column(name = "roni_blocks", insertable = false)
    public Integer roniBlocks;

    @Column(name = "roni_profile_version", insertable = false)
    public Short roniProfileVersion;

    @Column(name = "imported_by", nullable = false)
    public UUID importedBy;

    @Column(name = "imported_at", nullable = false, insertable = false, updatable = false)
    public Instant importedAt;
}
