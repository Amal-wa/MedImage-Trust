package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * Ligne de la table {@code login_throttle} ({@code iam/db/002_iam_stateless.sql}) : compteur de ralentissement par
 * adresse IP ou par identifiant de connexion inconnu, partagé par toutes les instances d'iam. La clé est le SHA-256 de
 * la portée et de la valeur : ni adresse ni identifiant n'est écrit en clair. Les lignes inactives sont purgées
 * ({@code iam_purge_expired}).
 */
@Entity(name = "LoginThrottle")
@Table(name = "login_throttle")
public class LoginThrottleEntity {

    @Id
    @Column(name = "key_hash", nullable = false)
    byte[] keyHash;

    @Column(name = "scope", nullable = false)
    String scope;

    @Column(name = "failed_count", nullable = false)
    int failedCount;

    @Column(name = "window_start")
    Instant windowStart;

    @Column(name = "lockout_level", nullable = false)
    int lockoutLevel;

    @Column(name = "locked_until")
    Instant lockedUntil;

    /** Pour Jakarta Persistence. */
    protected LoginThrottleEntity() {
    }
}
