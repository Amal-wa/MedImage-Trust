package tn.medimagetrust.iam.archfixture;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;

/** Violation volontaire de la règle 14 : une classe d'iam qui ouvre une connexion JDBC à la main. */
public final class IamManualJdbc {
    private IamManualJdbc() {}

    static int create(String url, String login) throws SQLException {
        try (Connection c = DriverManager.getConnection(url);
             PreparedStatement ps = c.prepareStatement("INSERT INTO account (login) VALUES (?)")) {
            ps.setString(1, login);
            return ps.executeUpdate();
        }
    }
}
