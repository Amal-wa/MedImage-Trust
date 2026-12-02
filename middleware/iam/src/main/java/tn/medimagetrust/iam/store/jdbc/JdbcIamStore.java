package tn.medimagetrust.iam.store.jdbc;

import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import javax.sql.DataSource;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * {@link IamStore} sur PostgreSQL, par JDBC simple (requêtes préparées, aucune concaténation de valeur).
 *
 * <p>Toute {@link SQLException} devient {@link IamStoreException}, sans le texte SQL ni les valeurs : l'appelant
 * refuse l'opération (échec fermé). Les mises à jour qui protègent contre le rejeu sont des {@code UPDATE … WHERE}
 * conditionnels avec {@code RETURNING} : atomiques sans verrou explicite.</p>
 */
public final class JdbcIamStore implements IamStore {

    private static final String ACCOUNT_COLUMNS = "id, login, password_phc, totp_secret_enc, totp_confirmed, "
            + "totp_pending_enc, totp_last_step, roles, etab, failed_count, failure_window_start, lockout_level, "
            + "locked_until";
    private static final String CODE_COLUMNS = "code_hash, account_id, client_id, redirect_uri, code_challenge, "
            + "auth_time, amr, expires_at, used_at, family_id, access_jti, access_exp";
    private static final String REFRESH_COLUMNS = "token_hash, family_id, account_id, client_id, auth_time, amr, "
            + "issued_at, expires_at, family_expires_at, used_at, revoked_at, access_jti, access_exp";

    /** Source de connexions JDBC. */
    @FunctionalInterface
    public interface ConnectionSource {
        Connection connect() throws SQLException;
    }

    private final ConnectionSource connections;

    public JdbcIamStore(ConnectionSource connections) {
        this.connections = Objects.requireNonNull(connections, "connections");
    }

    /** Magasin sur une source de données obtenue à chaque usage (JNDI dans le serveur). */
    public static JdbcIamStore on(Supplier<DataSource> dataSource) {
        Objects.requireNonNull(dataSource, "dataSource");
        return new JdbcIamStore(() -> dataSource.get().getConnection());
    }

    /** Erreur d'accès aux données, sans détail. */
    public static final class IamStoreException extends RuntimeException {
        IamStoreException() {
            super("Base de données d'iam indisponible", null, false, false);
        }
    }

    private interface Work<T> {
        T run(Connection c) throws SQLException;
    }

    private <T> T tx(Work<T> work) {
        try (Connection c = connections.connect()) {
            c.setAutoCommit(false);
            try {
                T result = work.run(c);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                c.rollback();
                throw e;
            }
        } catch (SQLException | RuntimeException e) {
            throw new IamStoreException();
        }
    }

    // ----------------------------------------------------------------- comptes

    @Override
    public Optional<Account> findAccountByLogin(String login) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT " + ACCOUNT_COLUMNS + " FROM account WHERE login = ?")) {
                ps.setString(1, login);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? Optional.of(account(rs)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public Optional<Account> findAccount(UUID id) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement("SELECT " + ACCOUNT_COLUMNS + " FROM account WHERE id = ?")) {
                ps.setObject(1, id);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? Optional.of(account(rs)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public void createAccount(Account a) {
        tx(c -> {
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO account (id, login, password_phc, "
                    + "totp_secret_enc, totp_confirmed, roles, etab) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                ps.setObject(1, a.id());
                ps.setString(2, a.login());
                ps.setString(3, a.passwordPhc());
                ps.setBytes(4, a.totpSecretEnc());
                ps.setBoolean(5, a.totpConfirmed());
                ps.setArray(6, c.createArrayOf("text", a.roles().toArray()));
                ps.setString(7, a.etab());
                ps.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public void saveThrottle(UUID id, ThrottlePolicy.State s) {
        update("UPDATE account SET failed_count = ?, failure_window_start = ?, lockout_level = ?, locked_until = ? "
                + "WHERE id = ?", ps -> {
            ps.setInt(1, s.failedCount());
            ps.setObject(2, odt(s.windowStart()));
            ps.setInt(3, s.lockoutLevel());
            ps.setObject(4, odt(s.lockedUntil()));
            ps.setObject(5, id);
        });
    }

    @Override
    public void updatePassword(UUID id, String phc) {
        update("UPDATE account SET password_phc = ? WHERE id = ?", ps -> {
            ps.setString(1, phc);
            ps.setObject(2, id);
        });
    }

    @Override
    public boolean advanceTotpStep(UUID id, long step) {
        return update("UPDATE account SET totp_last_step = ? WHERE id = ? AND totp_confirmed AND totp_last_step < ?",
                ps -> {
                    ps.setLong(1, step);
                    ps.setObject(2, id);
                    ps.setLong(3, step);
                }) == 1;
    }

    @Override
    public boolean confirmTotp(UUID id, long step) {
        return update("UPDATE account SET totp_confirmed = true, totp_last_step = ? WHERE id = ? "
                + "AND NOT totp_confirmed AND totp_secret_enc IS NOT NULL AND totp_last_step < ?", ps -> {
            ps.setLong(1, step);
            ps.setObject(2, id);
            ps.setLong(3, step);
        }) == 1;
    }

    @Override
    public void setPendingTotp(UUID id, byte[] sealed) {
        update("UPDATE account SET totp_pending_enc = ? WHERE id = ?", ps -> {
            ps.setBytes(1, sealed);
            ps.setObject(2, id);
        });
    }

    @Override
    public boolean activatePendingTotp(UUID id, byte[] expectedPending, byte[] sealedForActive, long step) {
        return update("UPDATE account SET totp_secret_enc = ?, totp_pending_enc = NULL, totp_confirmed = true, "
                + "totp_last_step = ? WHERE id = ? AND totp_pending_enc = ?", ps -> {
            ps.setBytes(1, sealedForActive);
            ps.setLong(2, step);
            ps.setObject(3, id);
            ps.setBytes(4, expectedPending);
        }) == 1;
    }

    // ----------------------------------------------------------------- codes d'autorisation

    @Override
    public void insertAuthCode(AuthCode a) {
        tx(c -> {
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO auth_code (code_hash, account_id, client_id, "
                    + "redirect_uri, code_challenge, auth_time, amr, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
                ps.setBytes(1, a.codeHash());
                ps.setObject(2, a.accountId());
                ps.setString(3, a.clientId());
                ps.setString(4, a.redirectUri());
                ps.setString(5, a.codeChallenge());
                ps.setObject(6, odt(a.authTime()));
                ps.setArray(7, c.createArrayOf("text", a.amr().toArray()));
                ps.setObject(8, odt(a.expiresAt()));
                ps.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public CodeUse consumeAuthCode(byte[] codeHash, Instant now) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement("UPDATE auth_code SET used_at = ? WHERE code_hash = ? "
                    + "AND used_at IS NULL RETURNING " + CODE_COLUMNS)) {
                ps.setObject(1, odt(now));
                ps.setBytes(2, codeHash);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return new CodeUse.Fresh(authCode(rs));
                    }
                }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT " + CODE_COLUMNS + " FROM auth_code WHERE code_hash = ?")) {
                ps.setBytes(1, codeHash);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? new CodeUse.Replayed(authCode(rs)) : new CodeUse.Unknown();
                }
            }
        });
    }

    @Override
    public void recordCodeIssue(byte[] codeHash, UUID familyId, String accessJti, Instant accessExp) {
        update("UPDATE auth_code SET family_id = ?, access_jti = ?, access_exp = ? WHERE code_hash = ?", ps -> {
            ps.setObject(1, familyId);
            ps.setString(2, accessJti);
            ps.setObject(3, odt(accessExp));
            ps.setBytes(4, codeHash);
        });
    }

    // ----------------------------------------------------------------- jetons de rafraîchissement

    @Override
    public void insertRefreshToken(RefreshToken t) {
        tx(c -> {
            try (PreparedStatement ps = c.prepareStatement("INSERT INTO refresh_token (token_hash, family_id, "
                    + "account_id, client_id, auth_time, amr, issued_at, expires_at, family_expires_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
                ps.setBytes(1, t.tokenHash());
                ps.setObject(2, t.familyId());
                ps.setObject(3, t.accountId());
                ps.setString(4, t.clientId());
                ps.setObject(5, odt(t.authTime()));
                ps.setArray(6, c.createArrayOf("text", t.amr().toArray()));
                ps.setObject(7, odt(t.issuedAt()));
                ps.setObject(8, odt(t.expiresAt()));
                ps.setObject(9, odt(t.familyExpiresAt()));
                ps.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public RefreshUse useRefreshToken(byte[] tokenHash, Instant now) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement("UPDATE refresh_token SET used_at = ? WHERE token_hash = ? "
                    + "AND used_at IS NULL AND revoked_at IS NULL RETURNING " + REFRESH_COLUMNS)) {
                ps.setObject(1, odt(now));
                ps.setBytes(2, tokenHash);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return new RefreshUse.Fresh(refresh(rs));
                    }
                }
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT " + REFRESH_COLUMNS + " FROM refresh_token WHERE token_hash = ?")) {
                ps.setBytes(1, tokenHash);
                try (ResultSet rs = ps.executeQuery()) {
                    return rs.next() ? new RefreshUse.Reused(refresh(rs)) : new RefreshUse.Unknown();
                }
            }
        });
    }

    @Override
    public List<IssuedAccess> revokeFamily(UUID familyId, Instant now) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "UPDATE refresh_token SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")) {
                ps.setObject(1, odt(now));
                ps.setObject(2, familyId);
                ps.executeUpdate();
            }
            List<IssuedAccess> issued = new ArrayList<>();
            for (String sql : new String[] {
                "SELECT access_jti, access_exp FROM refresh_token WHERE family_id = ? AND access_jti IS NOT NULL",
                "SELECT access_jti, access_exp FROM auth_code WHERE family_id = ? AND access_jti IS NOT NULL"}) {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, familyId);
                    try (ResultSet rs = ps.executeQuery()) {
                        while (rs.next()) {
                            issued.add(new IssuedAccess(rs.getString(1), instant(rs, 2)));
                        }
                    }
                }
            }
            return issued;
        });
    }

    @Override
    public void recordRefreshAccess(byte[] tokenHash, String accessJti, Instant accessExp) {
        update("UPDATE refresh_token SET access_jti = ?, access_exp = ? WHERE token_hash = ?", ps -> {
            ps.setString(1, accessJti);
            ps.setObject(2, odt(accessExp));
            ps.setBytes(3, tokenHash);
        });
    }

    // ----------------------------------------------------------------- codes de secours

    @Override
    public void replaceRecoveryCodes(UUID accountId, List<String> phcs, Instant now) {
        tx(c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "UPDATE recovery_code SET used_at = ? WHERE account_id = ? AND used_at IS NULL")) {
                ps.setObject(1, odt(now));
                ps.setObject(2, accountId);
                ps.executeUpdate();
            }
            try (PreparedStatement ps = c.prepareStatement(
                    "INSERT INTO recovery_code (account_id, code_phc) VALUES (?, ?)")) {
                for (String phc : phcs) {
                    ps.setObject(1, accountId);
                    ps.setString(2, phc);
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            return null;
        });
    }

    @Override
    public List<StoredRecoveryCode> unusedRecoveryCodes(UUID accountId) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement(
                    "SELECT id, code_phc FROM recovery_code WHERE account_id = ? AND used_at IS NULL ORDER BY id")) {
                ps.setObject(1, accountId);
                List<StoredRecoveryCode> out = new ArrayList<>();
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        out.add(new StoredRecoveryCode(rs.getLong(1), rs.getString(2)));
                    }
                }
                return out;
            }
        });
    }

    @Override
    public boolean useRecoveryCode(long id, Instant now) {
        return update("UPDATE recovery_code SET used_at = ? WHERE id = ? AND used_at IS NULL", ps -> {
            ps.setObject(1, odt(now));
            ps.setLong(2, id);
        }) == 1;
    }

    // ----------------------------------------------------------------- outils

    private interface Binder {
        void bind(PreparedStatement ps) throws SQLException;
    }

    private int update(String sql, Binder binder) {
        return tx(c -> {
            try (PreparedStatement ps = c.prepareStatement(sql)) {
                binder.bind(ps);
                return ps.executeUpdate();
            }
        });
    }

    private static OffsetDateTime odt(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }

    private static Instant instant(ResultSet rs, int column) throws SQLException {
        OffsetDateTime t = rs.getObject(column, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        OffsetDateTime t = rs.getObject(column, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
    }

    private static List<String> texts(ResultSet rs, String column) throws SQLException {
        Array a = rs.getArray(column);
        if (a == null) {
            return List.of();
        }
        return Arrays.asList((String[]) a.getArray());
    }

    private static Account account(ResultSet rs) throws SQLException {
        return new Account(rs.getObject("id", UUID.class), rs.getString("login"), rs.getString("password_phc"),
                rs.getBytes("totp_secret_enc"), rs.getBoolean("totp_confirmed"), rs.getBytes("totp_pending_enc"),
                rs.getLong("totp_last_step"), texts(rs, "roles"), rs.getString("etab"),
                new ThrottlePolicy.State(rs.getInt("failed_count"), instant(rs, "failure_window_start"),
                        rs.getInt("lockout_level"), instant(rs, "locked_until")));
    }

    private static AuthCode authCode(ResultSet rs) throws SQLException {
        return new AuthCode(rs.getBytes("code_hash"), rs.getObject("account_id", UUID.class),
                rs.getString("client_id"), rs.getString("redirect_uri"), rs.getString("code_challenge"),
                instant(rs, "auth_time"), texts(rs, "amr"), instant(rs, "expires_at"), instant(rs, "used_at"),
                rs.getObject("family_id", UUID.class), rs.getString("access_jti"), instant(rs, "access_exp"));
    }

    private static RefreshToken refresh(ResultSet rs) throws SQLException {
        return new RefreshToken(rs.getBytes("token_hash"), rs.getObject("family_id", UUID.class),
                rs.getObject("account_id", UUID.class), rs.getString("client_id"), instant(rs, "auth_time"),
                texts(rs, "amr"), instant(rs, "issued_at"), instant(rs, "expires_at"),
                instant(rs, "family_expires_at"), instant(rs, "used_at"), instant(rs, "revoked_at"),
                rs.getString("access_jti"), instant(rs, "access_exp"));
    }
}
