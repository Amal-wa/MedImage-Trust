package tn.medimagetrust.archfixture;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/** Fixture du test d'architecture : JDBC direct par une source de données, sans DriverManager (règle 14). */
public final class DataSourceJdbc {
    private DataSourceJdbc() {}

    static void purge(DataSource ds) throws SQLException {
        try (Connection c = ds.getConnection(); Statement st = c.createStatement()) {
            st.execute("SELECT 1");
        }
    }
}
