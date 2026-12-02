package tn.medimagetrust.common.security;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.common.log.SafeLog;

import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Objects;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Liste de révocation PostgreSQL (table {@code revoked_token} de {@code iam/db/001_iam.sql}), par JDBC simple.
 *
 * <p>Bean CDI (api) : source de données JNDI {@value #DATASOURCE}, dont le compte est membre de
 * {@code revocation_reader} (lecture seule). iam fournit sa propre instance ({@link #JdbcTokenRevocationList(Supplier)})
 * sur sa source {@code java:jboss/datasources/MedImageIamDS} (compte membre de {@code iam_app}, qui écrit). La
 * recherche est faite à la première requête, jamais au déploiement : une source absente ne bloque pas le
 * déploiement, elle fait refuser les jetons.</p>
 *
 * <p><b>Échec fermé.</b> Source introuvable, base injoignable, erreur SQL ou {@code jti} mal formé :
 * {@link #isRevoked} répond <b>vrai</b> (jeton refusé) ; {@link #revoke} lève une exception (la déconnexion est
 * refusée, jamais annoncée réussie à tort).</p>
 */
@ApplicationScoped
public class JdbcTokenRevocationList implements TokenRevocationList {

    /** Nom JNDI de la source de données d'api. */
    public static final String DATASOURCE = "java:jboss/datasources/MedImageDS";

    /** {@code jti} accepté : base64url, 16 à 64 caractères (iam émet 22 caractères, 128 bits). */
    private static final Pattern JTI = Pattern.compile("[A-Za-z0-9_-]{16,64}");

    private final Supplier<DataSource> dataSource;
    private volatile DataSource cached;

    /** Bean CDI : source de données JNDI. */
    public JdbcTokenRevocationList() {
        this.dataSource = null;
    }

    /** Source de données donnée (tests d'intégration, outils). */
    public JdbcTokenRevocationList(DataSource dataSource) {
        Objects.requireNonNull(dataSource, "dataSource");
        this.dataSource = () -> dataSource;
    }

    /** Source de données obtenue à chaque usage (iam : sa propre source JNDI, cherchée à la demande). */
    public JdbcTokenRevocationList(Supplier<DataSource> dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    @Override
    public boolean isRevoked(String jti) {
        if (jti == null || !JTI.matcher(jti).matches()) {
            return true;
        }
        try (Connection c = connection();
             PreparedStatement ps = c.prepareStatement("SELECT 1 FROM revoked_token WHERE jti = ?")) {
            ps.setString(1, jti);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException | RuntimeException e) {
            SafeLog.error("Liste de révocation illisible : jeton refusé (échec fermé)");
            return true;
        }
    }

    @Override
    public void revoke(String jti, Instant exp) {
        if (jti == null || !JTI.matcher(jti).matches() || exp == null) {
            throw new IllegalArgumentException("Révocation invalide");
        }
        try (Connection c = connection();
             PreparedStatement ps = c.prepareStatement(
                     "INSERT INTO revoked_token (jti, expires_at) VALUES (?, ?) ON CONFLICT (jti) DO NOTHING")) {
            ps.setString(1, jti);
            ps.setTimestamp(2, Timestamp.from(exp));
            ps.executeUpdate();
        } catch (SQLException e) {
            SafeLog.error("Révocation impossible : opération refusée");
            throw new IllegalStateException("Révocation impossible");
        }
    }

    private Connection connection() throws SQLException {
        return source().getConnection();
    }

    private DataSource source() {
        if (dataSource != null) {
            return dataSource.get();
        }
        DataSource ds = cached;
        if (ds == null) {
            try {
                ds = InitialContext.doLookup(DATASOURCE);
            } catch (NamingException e) {
                throw new IllegalStateException("Source de données de révocation introuvable");
            }
            cached = ds;
        }
        return ds;
    }
}
