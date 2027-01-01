package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Rapport d'analyse d'une copie suspecte (CU08). Ajout seul ; jamais une preuve. */
@Entity(name = "AnalysisResult")
@Table(name = "analysis_result")
public class AnalysisResultRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "job_id", nullable = false)
    public UUID jobId;

    @Column(name = "file_sha256", nullable = false)
    public byte[] fileSha256;

    @Column(name = "outcome", nullable = false)
    public String outcome;

    /** Absent si aucune comparaison n'a été possible. */
    @Column(name = "threshold")
    public Double threshold;
}
