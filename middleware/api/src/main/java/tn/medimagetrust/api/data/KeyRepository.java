package tn.medimagetrust.api.data;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Établissement émetteur, numéros de KEK et registre des clés publiques. Aucun octet de clé secrète ici. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface KeyRepository {

    /** Clé publique d'un kid, quel que soit l'établissement ({@code signing_key_lookup}). */
    record PublicKeyRow(int kid, int issuerId, byte[] publicKey, Instant validFrom, Instant validTo,
                        Instant revokedAt) {
    }

    StatelessSession session();

    @Find
    Optional<TenantIssuerRow> issuer(java.util.UUID tenantId);

    @Insert
    void insert(TenantIssuerRow issuer);

    @Query("from KekKey where status = 'active'")
    Optional<KekKeyRow> activeKek();

    @Find
    Optional<KekKeyRow> kek(int kid);

    @Query("from KekKey order by kid")
    List<KekKeyRow> keks();

    @Insert
    void insert(KekKeyRow kek);

    /** Retire le kid actif : il ne sert plus qu'à lire et à vérifier. */
    @Query("update KekKey set status = 'retired', retiredAt = :now where kid = :kid and status = 'active'")
    int retireKek(int kid, Instant now);

    @Query("from SigningKey order by kid, usage")
    List<SigningKeyRow> signingKeys();

    @Insert
    void insert(SigningKeyRow key);

    @Query("update SigningKey set validTo = :end where kid = :kid and validTo is null and revokedAt is null")
    int endValidity(int kid, Instant end);

    default int nextIssuerId() {
        return nextValue("tenant_issuer_seq");
    }

    default int nextKid() {
        return nextValue("kek_kid_seq");
    }

    private int nextValue(String sequence) {
        return session().createNativeQuery("SELECT nextval(cast(:sequence as regclass))", Long.class)
                .setParameter("sequence", sequence).getSingleResult().intValue();
    }

    /** Clé de signature de W de ce kid ; vide si le kid n'est pas enregistré. */
    default Optional<PublicKeyRow> lookup(int kid) {
        return session().createNativeQuery("SELECT kid, issuer_id, public_key, valid_from, valid_to, revoked_at "
                        + "FROM signing_key_lookup(:kid)", PublicKeyRow.class)
                .setParameter("kid", kid)
                .addScalar("kid", Integer.class).addScalar("issuer_id", Integer.class)
                .addScalar("public_key", byte[].class).addScalar("valid_from", Instant.class)
                .addScalar("valid_to", Instant.class).addScalar("revoked_at", Instant.class)
                .uniqueResultOptional();
    }
}
