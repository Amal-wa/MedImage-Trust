package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.common.web.NoStore;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC03")
@DisplayName("GET /api/whoami : tous les rôles, seulement sub et rôles")
class WhoAmIResourceTest {

    @Test
    @DisplayName("Renvoie {\"sub\":…,\"roles\":[…]} et rien d'autre (ni établissement, ni jti)")
    void body() {
        SecurityContext sc = new TokenSecurityContext(new MedImagePrincipal("u-7f3a9c", UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04"),
                Set.of(Roles.SPECIALISTE, Roles.CLINICIEN), "H1", Instant.EPOCH, List.of("pwd", "otp"), "jti-9"), true);
        assertEquals("{\"sub\":\"u-7f3a9c\",\"roles\":[\"clinicien\",\"specialiste\"]}", new WhoAmIResource().whoami(sc));
    }

    @Test
    @DisplayName("@RolesAllowed avec tous les rôles de Roles.ALL, @NoStore")
    void annotations() throws NoSuchMethodException {
        var method = WhoAmIResource.class.getMethod("whoami", SecurityContext.class);
        assertEquals(Roles.ALL, Set.of(method.getAnnotation(RolesAllowed.class).value()));
        assertEquals(Roles.ALL, Set.of(WhoAmIResource.class.getAnnotation(RolesAllowed.class).value()));
        assertTrue(method.isAnnotationPresent(NoStore.class));
    }
}
