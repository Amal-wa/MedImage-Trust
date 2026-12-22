package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Registre des copies émises (ajout seul) et des copies reçues (lecture seule) du tenant de la session. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface EmissionRepository {

    StatelessSession session();

    @Insert
    void insert(EmissionRow emission);

    /** Copie émise par ce compte ; vide pour un autre émetteur, même du même établissement. */
    @Query("from Emission where id = :id and requestedBy = :subject")
    Optional<EmissionRow> emission(UUID id, UUID subject);

    /** Copies marquées d'une image : le registre lu par l'analyse d'une fuite. */
    @Query("from Emission where imageId = :image and degraded = false order by issuedAt, id")
    List<EmissionRow> markedCopies(UUID image);

    /**
     * Dépose la copie chez son destinataire ({@code deposit_reception}) : seul chemin d'écriture vers un autre tenant.
     * À appeler avant tout événement d'audit de la même transaction (ordre des verrous des deux chaînes).
     */
    default void deposit(UUID emission, String correlationId) {
        session().createNativeQuery("SELECT 1 FROM (SELECT deposit_reception(:emission, :corr)) AS depot",
                        Integer.class)
                .setParameter("emission", emission).setParameter("corr", correlationId).getSingleResult();
    }

    @Query("from Reception where recipientSubject = :subject order by receivedAt desc, emissionId")
    List<ReceptionRow> receivedBy(UUID subject, Limit limit);

    /** Copie reçue par ce compte ; vide pour un autre destinataire. */
    @Query("from Reception where emissionId = :emission and recipientSubject = :subject")
    Optional<ReceptionRow> reception(UUID emission, UUID subject);
}
