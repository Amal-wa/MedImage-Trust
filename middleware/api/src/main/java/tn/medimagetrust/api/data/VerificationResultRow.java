package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Verdict de la vérification d'une copie (CU06). Ajout seul. */
@Entity(name = "VerificationResult")
@Table(name = "verification_result")
public class VerificationResultRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "job_id", nullable = false)
    public UUID jobId;

    @Column(name = "file_sha256", nullable = false)
    public byte[] fileSha256;

    @Column(name = "conformant", nullable = false)
    public boolean conformant;

    /** Absent si la copie est introuvable au registre. */
    @Column(name = "reason")
    public String reason;
}
