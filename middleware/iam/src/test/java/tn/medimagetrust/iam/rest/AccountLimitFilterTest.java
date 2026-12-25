package tn.medimagetrust.iam.rest;

import jakarta.annotation.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RecentAuthenticationFilter;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.iam.testsupport.IamFixture;

import java.time.Clock;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Limite des comptes gérés par iam : sa place parmi les filtres et son échec fermé. Le décompte : {@code SignInAlertsPostgresTest}. */
@Tag("SEC08")
@DisplayName("Limite par compte sur /admin/comptes")
class AccountLimitFilterTest {

    private final AccountLimitFilter filter = new AccountLimitFilter(new UsageLimits(new DataSessions(() -> {
        throw new IllegalStateException("base absente");
    }), Clock.systemUTC()));

    @Test
    @DisplayName("Compteur illisible : 503, la requête n'atteint pas la ressource")
    void failsClosed() {
        IamFixture.ApiRequest request = new IamFixture.ApiRequest(null, null);
        request.securityContext = new TokenSecurityContext(new MedImagePrincipal(UUID.randomUUID().toString(), UUID.randomUUID(),
                Set.of(Roles.ADMINISTRATEUR), null, null, List.of(), "jti"), true);
        filter.filter(request.context());
        assertEquals(503, request.aborted.getStatus());
    }

    @Test
    @DisplayName("Sans principal : rien à compter, le filtre de rôle a déjà répondu")
    void anonymous() {
        IamFixture.ApiRequest request = new IamFixture.ApiRequest(null, null);
        filter.filter(request.context());
        assertNull(request.aborted);
    }

    @Test
    @DisplayName("Après le contrôle du rôle, avant la ré-authentification ; posé sur les mêmes ressources que lui")
    void order() {
        int role = AdminOnlyFilter.class.getAnnotation(Priority.class).value();
        int limit = AccountLimitFilter.class.getAnnotation(Priority.class).value();
        int reauth = RecentAuthenticationFilter.class.getAnnotation(Priority.class).value();
        assertTrue(role < limit && limit < reauth);
        assertTrue(AccountLimitFilter.class.isAnnotationPresent(AdminOnly.class));
    }
}
