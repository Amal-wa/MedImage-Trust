package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code copie_recue} ({@code api/db/migration/V6__api_metier.sql}). Copie reçue (côté destinataire),
 * écrite seulement par la fonction SQL {@code livrer_copie} ; lue par api.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "CopieRecue")
@Table(name = "copie_recue")
public class CopieRecueEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "emetteur_tenant", nullable = false)
    UUID emetteurTenant;

    @Column(name = "etablissement_emetteur", nullable = false)
    String etablissementEmetteur;

    @Column(name = "destinataire_compte", nullable = false)
    UUID destinataireCompte;

    @Column(name = "flux", nullable = false)
    String flux;

    @Column(name = "modalite", nullable = false)
    String modalite;

    @Column(name = "kid")
    Integer kid;

    @Column(name = "issuer_id", nullable = false)
    int issuerId;

    @Column(name = "version_s")
    Short versionS;

    @Column(name = "b_eff")
    Short bEff;

    @Column(name = "issued_at", nullable = false)
    Instant issuedAt;

    @Column(name = "sop_instance_uid", nullable = false)
    String sopInstanceUid;

    @Column(name = "sha256", nullable = false)
    byte[] sha256;

    @Column(name = "degradee", nullable = false)
    boolean degradee;

    @Column(name = "kid_stockage", nullable = false)
    int kidStockage;

    @Column(name = "recue_le", insertable = false, updatable = false)
    Instant recueLe;

    /** Pour Jakarta Persistence. */
    protected CopieRecueEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public CopieRecueEntity(UUID id, UUID emetteurTenant, String etablissementEmetteur, UUID destinataireCompte,
                            String flux, String modalite, Integer kid, int issuerId, Short versionS, Short bEff,
                            Instant issuedAt, String sopInstanceUid, byte[] sha256, boolean degradee, int kidStockage) {
        this.id = id;
        this.emetteurTenant = emetteurTenant;
        this.etablissementEmetteur = etablissementEmetteur;
        this.destinataireCompte = destinataireCompte;
        this.flux = flux;
        this.modalite = modalite;
        this.kid = kid;
        this.issuerId = issuerId;
        this.versionS = versionS;
        this.bEff = bEff;
        this.issuedAt = issuedAt;
        this.sopInstanceUid = sopInstanceUid;
        this.sha256 = sha256;
        this.degradee = degradee;
        this.kidStockage = kidStockage;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code emetteur_tenant}. */
    public UUID emetteurTenant() {
        return emetteurTenant;
    }

    /** Colonne {@code etablissement_emetteur}. */
    public String etablissementEmetteur() {
        return etablissementEmetteur;
    }

    /** Colonne {@code destinataire_compte}. */
    public UUID destinataireCompte() {
        return destinataireCompte;
    }

    /** Colonne {@code flux}. */
    public String flux() {
        return flux;
    }

    /** Colonne {@code modalite}. */
    public String modalite() {
        return modalite;
    }

    /** Colonne {@code kid}. */
    public Integer kid() {
        return kid;
    }

    /** Colonne {@code issuer_id}. */
    public int issuerId() {
        return issuerId;
    }

    /** Colonne {@code version_s}. */
    public Short versionS() {
        return versionS;
    }

    /** Colonne {@code b_eff}. */
    public Short bEff() {
        return bEff;
    }

    /** Colonne {@code issued_at}. */
    public Instant issuedAt() {
        return issuedAt;
    }

    /** Colonne {@code sop_instance_uid}. */
    public String sopInstanceUid() {
        return sopInstanceUid;
    }

    /** Colonne {@code sha256}. */
    public byte[] sha256() {
        return sha256 == null ? null : sha256.clone();
    }

    /** Colonne {@code degradee}. */
    public boolean degradee() {
        return degradee;
    }

    /** Colonne {@code kid_stockage}. */
    public int kidStockage() {
        return kidStockage;
    }

    /** Colonne {@code recue_le}. */
    public Instant recueLe() {
        return recueLe;
    }
}
