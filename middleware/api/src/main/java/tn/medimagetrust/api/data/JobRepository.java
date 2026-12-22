package tn.medimagetrust.api.data;

import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** Traitements asynchrones du tenant de la session. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface JobRepository {

    StatelessSession session();

    @Insert
    void insert(ProcessingJobRow job);

    /** Traitement demandé par ce compte ; vide pour tout autre compte. */
    @Query("from ProcessingJob where id = :id and subject = :subject")
    Optional<ProcessingJobRow> job(UUID id, UUID subject);

    /** Fin d'un traitement. Rend 0 s'il était déjà terminé. */
    @Query("update ProcessingJob set state = :state, reason = :reason, finishedAt = :now "
            + "where id = :id and state = 'en_cours'")
    int finish(UUID id, String state, String reason, Instant now);
}
