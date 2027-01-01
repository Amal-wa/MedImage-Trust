package tn.medimagetrust.common.log;

import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.common.testsupport.FakeRequest;

import java.lang.reflect.Proxy;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

@Tag("SEC07")
@DisplayName("Identifiant de corrélation : repris s'il est sûr, sinon généré ; renvoyé dans la réponse")
class CorrelationIdFilterTest {

    @AfterEach
    void clear() {
        Correlation.clear();
    }

    private static ContainerResponseContext response(MultivaluedMap<String, Object> headers) {
        return (ContainerResponseContext) Proxy.newProxyInstance(CorrelationIdFilterTest.class.getClassLoader(),
                new Class<?>[] {ContainerResponseContext.class}, (p, m, a) -> {
                    if (m.getName().equals("getHeaders")) {
                        return headers;
                    }
                    throw new UnsupportedOperationException(m.getName());
                });
    }

    private static String roundTrip(FakeRequest r) {
        CorrelationIdFilter filter = new CorrelationIdFilter();
        filter.filter(r.context());
        String during = Correlation.current();
        assertEquals(during, r.properties.get(Correlation.PROPERTY));
        MultivaluedMap<String, Object> headers = new MultivaluedHashMap<>();
        filter.filter(r.context(), response(headers));
        assertEquals(during, headers.getFirst(Correlation.HEADER));
        assertEquals(Correlation.NONE, Correlation.current(), "retiré du fil à la fin de la requête");
        return during;
    }

    @Test
    @DisplayName("Identifiant conforme : repris")
    void reused() {
        assertEquals("Abc-12345678", roundTrip(new FakeRequest().header(Correlation.HEADER, "Abc-12345678")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"court", "avec espace 12345", "x\r\nFAUX: oui-123456", "a_b_c_d_e_f", "é12345678"})
    @DisplayName("Identifiant non conforme : remplacé par un UUID aléatoire")
    void replaced(String received) {
        String id = roundTrip(new FakeRequest().header(Correlation.HEADER, received));
        assertNotEquals(received, id);
        assertDoesNotThrow(() -> UUID.fromString(id));
    }

    @Test
    @DisplayName("Trop long (65 caractères), absent ou en double : UUID")
    void otherCases() {
        assertDoesNotThrow(() -> UUID.fromString(roundTrip(new FakeRequest().header(Correlation.HEADER,
                "a".repeat(65)))));
        assertDoesNotThrow(() -> UUID.fromString(roundTrip(new FakeRequest())));
        assertDoesNotThrow(() -> UUID.fromString(roundTrip(new FakeRequest()
                .header(Correlation.HEADER, "Abc-12345678").header(Correlation.HEADER, "Def-12345678"))));
    }
}
