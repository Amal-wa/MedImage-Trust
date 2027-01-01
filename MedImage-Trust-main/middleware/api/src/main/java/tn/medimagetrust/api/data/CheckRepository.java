package tn.medimagetrust.api.data;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Résultats des vérifications et des analyses du tenant de la session (ajout seul). */
@Repository(dataStore = ApiPersistence.UNIT)
public interface CheckRepository {

    StatelessSession session();

    @Insert
    void insert(VerificationResultRow result);

    @Insert
    void insert(AnalysisResultRow result);

    @Insert
    void insert(AnalysisAccusationRow accusation);

    @Find
    Optional<VerificationResultRow> verification(UUID jobId);

    @Find
    Optional<AnalysisResultRow> analysis(UUID jobId);

    @Query("from AnalysisAccusation where jobId = :job order by score desc, recipientId")
    List<AnalysisAccusationRow> accusations(UUID job);
}
