package tn.medimagetrust.iam.rest;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonValue;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Contrat de {@code POST /oauth/authorize} entre la PWA et iam ({@code frontend/contract/iam-authorize.json}), joué
 * contre le vrai iam (sans serveur). Le même fichier est joué contre l'iam simulé de la PWA
 * ({@code frontend/tests/unit/iam-contract.test.ts}) : noms de champs, formats et résultats identiques des deux côtés.
 */
@DisplayName("Contrat /oauth/authorize (frontend/contract/iam-authorize.json) : le vrai iam")
class IamAuthorizeContractTest {

    private static final Path CONTRACT = Path.of("..", "..", "frontend", "contract", "iam-authorize.json");
    private static final AtomicInteger IP = new AtomicInteger(1);
    private static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([A-Z_]+)}");

    private static JsonObject contract() throws IOException {
        try (JsonReader r = Json.createReader(Files.newBufferedReader(CONTRACT, StandardCharsets.UTF_8))) {
            return r.readObject();
        }
    }

    private static String fill(String text, Map<String, String> v) {
        Matcher m = PLACEHOLDER.matcher(text);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String value = v.get(m.group(1));
            if (value == null) {
                throw new AssertionError("remplacement inconnu : " + m.group(1));
            }
            m.appendReplacement(out, Matcher.quoteReplacement(value));
        }
        return m.appendTail(out).toString();
    }

    private static String outcome(Response r) {
        String location = r.getHeaderString("Location");
        if (r.getStatus() == 400 && location == null) {
            return "rejected";
        }
        String error = TestSupport.locationParam(r, "error");
        return TestSupport.locationParam(r, "code") != null ? "code" : error != null ? error : "statut " + r.getStatus();
    }

    @TestFactory
    Stream<DynamicTest> cases() throws IOException {
        JsonObject contract = contract();
        Map<String, String> base = new LinkedHashMap<>();
        contract.getJsonObject("base").forEach((k, v) -> base.put(k, ((jakarta.json.JsonString) v).getString()));
        return contract.getJsonArray("cases").stream().map(JsonValue::asJsonObject).map(c -> DynamicTest.dynamicTest(
                c.getString("name"), () -> {
                    IamFixture f = new IamFixture();
                    OAuthResource oauth = new OAuthResource(f.components, f.clock);
                    IamFixture.TestAccount account = f.createAccount("contrat-h1", List.of(Roles.CLINICIEN));
                    if ("confirmed".equals(c.getString("account"))) {
                        Response first = authorize(oauth, f, Map.of("username", account.login(), "password",
                                account.passwordText(), "totp", f.totpNow(account), "tenant", f.tenant.toString()));
                        assertEquals("code", outcome(first), "première connexion (confirmation du TOTP)");
                        f.clock.advance(Duration.ofSeconds(30));
                    }
                    UUID other = f.newTenant("autre-contrat");
                    String recovery = account.recoveryCodes().getFirst();
                    String totp = f.totpNow(account);
                    Map<String, String> v = new HashMap<>();
                    v.put("CLIENT_ID", IamFixture.CLIENT_ID);
                    v.put("REDIRECT_URI", IamFixture.REDIRECT);
                    v.put("STATE", "etat-contrat-0123456789");
                    v.put("CHALLENGE", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
                    v.put("TENANT", f.tenant.toString());
                    v.put("TENANT_UPPER", f.tenant.toString().toUpperCase(Locale.ROOT));
                    v.put("TENANT_OTHER", other.toString());
                    v.put("LOGIN", account.login());
                    v.put("LOGIN_UPPER", account.login().toUpperCase(Locale.ROOT));
                    v.put("PASSWORD", account.passwordText());
                    v.put("PASSWORD_WRONG", f.randomPasswordText());
                    v.put("TOTP", totp);
                    v.put("TOTP_WRONG", "000000".equals(totp) ? "111111" : "000000");
                    v.put("RECOVERY", recovery);
                    v.put("RECOVERY_SPACED", (recovery.substring(0, 5) + " " + recovery.substring(5))
                            .toLowerCase(Locale.ROOT));
                    Map<String, String> fields = new LinkedHashMap<>(base);
                    c.getJsonObject("set").forEach((k, value) -> {
                        if (value.getValueType() == JsonValue.ValueType.NULL) {
                            fields.remove(k);
                        } else {
                            fields.put(k, ((jakarta.json.JsonString) value).getString());
                        }
                    });
                    Map<String, String> filled = new LinkedHashMap<>();
                    fields.forEach((k, value) -> filled.put(k, fill(value, v)));
                    assertEquals(c.getString("expect"), outcome(post(oauth, filled)), c.getString("name"));
                }));
    }

    /** Requête valide pour un compte, champs donnés en plus ou à la place. */
    private static Response authorize(OAuthResource oauth, IamFixture f, Map<String, String> fields) {
        Map<String, String> all = new LinkedHashMap<>(Map.of("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", "etat-contrat-0123456789",
                "code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256"));
        all.putAll(fields);
        return post(oauth, all);
    }

    private static Response post(OAuthResource oauth, Map<String, String> fields) {
        MultivaluedMap<String, String> form = new MultivaluedHashMap<>();
        fields.forEach(form::add);
        int n = IP.getAndIncrement();
        return oauth.authorize(form, TestSupport.connection("100.80." + ((n >> 8) & 0xff) + "." + (n & 0xff)));
    }
}
