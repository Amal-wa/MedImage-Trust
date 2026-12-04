package tn.medimagetrust.iam.store;

import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès aux données d'iam (schéma {@code iam/db/001_iam.sql}). Implémentation de production :
 * {@code iam.store.data.RepositoryIamStore} (dépôt Jakarta Data) ; implémentation en mémoire : sources de test seulement.
 *
 * <p>Toute erreur d'accès lève une exception non vérifiée : l'appelant refuse l'opération (échec fermé). Les mises à
 * jour qui protègent contre le rejeu (pas TOTP, code d'autorisation, jeton de rafraîchissement, code de secours) sont
 * conditionnelles et atomiques : deux requêtes simultanées ne peuvent pas utiliser deux fois la même valeur.</p>
 */
public interface IamStore {

    // ----------------------------------------------------------------- comptes

    Optional<Account> findAccountByLogin(String login);

    Optional<Account> findAccount(UUID id);

    /** Création (outil d'administration seulement : le rôle SQL d'iam n'a pas le droit INSERT sur account). */
    void createAccount(Account account);

    void saveThrottle(UUID id, ThrottlePolicy.State state);

    void updatePassword(UUID id, String phc);

    /** Enregistre le pas TOTP accepté, seulement s'il est postérieur au dernier ; faux sinon (rejeu). */
    boolean advanceTotpStep(UUID id, long step);

    /** Première connexion : confirme le TOTP créé avec le compte, avec le pas accepté ; faux si rejeu. */
    boolean confirmTotp(UUID id, long step);

    /** Enrôlement : secret en attente (chiffré). */
    void setPendingTotp(UUID id, byte[] sealed);

    /** Confirmation de l'enrôlement : le secret en attente devient le secret actif ; faux si l'attente a changé. */
    boolean activatePendingTotp(UUID id, byte[] expectedPending, byte[] sealedForActive, long step);

    // ----------------------------------------------------------------- codes d'autorisation

    /** Code d'autorisation (condensat SHA-256 du code de 256 bits). */
    record AuthCode(byte[] codeHash, UUID accountId, String clientId, String redirectUri, String codeChallenge,
                    Instant authTime, List<String> amr, Instant expiresAt, Instant usedAt, UUID familyId,
                    String accessJti, Instant accessExp) {
        public AuthCode {
            Objects.requireNonNull(codeHash, "codeHash");
            codeHash = codeHash.clone();
            amr = List.copyOf(amr);
        }

        @Override
        public byte[] codeHash() {
            return codeHash.clone();
        }
    }

    /** Résultat de la consommation d'un code. */
    sealed interface CodeUse {
        /** Premier usage : le code est maintenant marqué utilisé. */
        record Fresh(AuthCode code) implements CodeUse {
        }

        /** Code déjà utilisé : rejeu (RFC 9700 §2.1.2 : révoquer ce qu'il a émis). */
        record Replayed(AuthCode code) implements CodeUse {
        }

        /** Code inconnu. */
        record Unknown() implements CodeUse {
        }
    }

    void insertAuthCode(AuthCode code);

    /** Marque le code utilisé s'il ne l'était pas (atomique). */
    CodeUse consumeAuthCode(byte[] codeHash, Instant now);

    /** Ce que l'échange du code a émis : famille de rafraîchissement et jeton d'accès. */
    void recordCodeIssue(byte[] codeHash, UUID familyId, String accessJti, Instant accessExp);

    // ----------------------------------------------------------------- jetons de rafraîchissement

    /** Jeton de rafraîchissement (condensat SHA-256 du jeton opaque de 256 bits). */
    record RefreshToken(byte[] tokenHash, UUID familyId, UUID accountId, String clientId, Instant authTime,
                        List<String> amr, Instant issuedAt, Instant expiresAt, Instant familyExpiresAt,
                        Instant usedAt, Instant revokedAt, String accessJti, Instant accessExp) {
        public RefreshToken {
            Objects.requireNonNull(tokenHash, "tokenHash");
            tokenHash = tokenHash.clone();
            amr = List.copyOf(amr);
        }

        @Override
        public byte[] tokenHash() {
            return tokenHash.clone();
        }
    }

    /** Résultat de l'usage d'un jeton de rafraîchissement. */
    sealed interface RefreshUse {
        /** Premier usage d'un jeton non révoqué : il est maintenant marqué utilisé. */
        record Fresh(RefreshToken token) implements RefreshUse {
        }

        /** Jeton déjà utilisé ou révoqué : réutilisation (RFC 9700 §4.14.2 : révoquer la famille). */
        record Reused(RefreshToken token) implements RefreshUse {
        }

        /** Jeton inconnu. */
        record Unknown() implements RefreshUse {
        }
    }

    /** Jeton d'accès émis, pour sa révocation. */
    record IssuedAccess(String jti, Instant exp) {
    }

    void insertRefreshToken(RefreshToken token);

    /** Marque le jeton utilisé s'il ne l'était pas et n'est pas révoqué (atomique). */
    RefreshUse useRefreshToken(byte[] tokenHash, Instant now);

    /** Révoque toute la famille ; renvoie les jetons d'accès qu'elle a émis (à mettre dans revoked_token). */
    List<IssuedAccess> revokeFamily(UUID familyId, Instant now);

    void recordRefreshAccess(byte[] tokenHash, String accessJti, Instant accessExp);

    // ----------------------------------------------------------------- codes de secours

    /** Code de secours stocké. */
    record StoredRecoveryCode(long id, String phc) {
    }

    /** Remplace les codes de secours : les anciens sont marqués utilisés, les nouveaux insérés. */
    void replaceRecoveryCodes(UUID accountId, List<String> phcs, Instant now);

    List<StoredRecoveryCode> unusedRecoveryCodes(UUID accountId);

    /** Marque le code utilisé s'il ne l'était pas (atomique) ; faux si déjà utilisé. */
    boolean useRecoveryCode(long id, Instant now);
}
