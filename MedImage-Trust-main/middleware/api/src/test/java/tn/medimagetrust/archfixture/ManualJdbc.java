package tn.medimagetrust.archfixture;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/** Fixture du test d'architecture : connexion JDBC ouverte à la main (doit violer la règle 14). */
public final class ManualJdbc {
    private ManualJdbc() {}

    static boolean exists(String url, String jti) throws SQLException {
        try (Connection c = DriverManager.getConnection(url);
             PreparedStatement ps = c.prepareStatement("SELECT 1 FROM revoked_token WHERE jti = ?")) {
            ps.setString(1, jti);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }
}
