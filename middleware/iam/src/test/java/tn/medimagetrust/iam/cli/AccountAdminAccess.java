package tn.medimagetrust.iam.cli;

import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.iam.store.IamStore;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.time.Clock;
import java.util.UUID;

/** Accès de test à {@link AccountAdmin} depuis un autre paquet (tests PostgreSQL). */
public final class AccountAdminAccess {

    private AccountAdminAccess() {
    }

    /** {@code disable} par la logique de l'outil ; échec : AssertionError avec le message de l'outil. */
    public static void disable(IamStore store, AuditSink audit, UUID tenant, String login) {
        StringWriter text = new StringWriter();
        AccountAdmin.Options o = AccountAdmin.options(new String[] {"disable", "--jdbc-url", "jdbc:postgresql://test",
            "--db-user", "medimage_admin", "--tenant", tenant.toString(), "--login", login}).orElseThrow();
        if (AccountAdmin.setDisabled(store, audit, Clock.systemUTC(), o, true, new PrintWriter(text, true)).isEmpty()) {
            throw new AssertionError(text.toString());
        }
    }
}
