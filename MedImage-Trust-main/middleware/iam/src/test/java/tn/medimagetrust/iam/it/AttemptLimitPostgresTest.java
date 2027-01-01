package tn.medimagetrust.iam.it;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.mfa.MfaService;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.LoginService;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Vrais verrous de ligne, deux instances d'iam. Les mêmes règles à travers les adresses HTTP : {@code AttemptLimitTest}. */
@Tag("postgres")
@Tag("SEC02")
@DisplayName("PostgreSQL 18 : essais simultanés de mot de passe et de code TOTP, limités par compte")
class AttemptLimitPostgresTest {

    private static final int BURST = 16;

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory unit;
    private static EntityManagerFactory adminUnit;
    private static SecretKey key;

    private final SecureRandom random = new SecureRandom();
    private final PasswordHasher hasher = new PasswordHasher(new PasswordHasher.Params(1024, 1, 1), random);
    private final TotpSecretCipher cipher = new TotpSecretCipher(() -> key, random);
    private final TestSupport.RecordingAuditSink audit = new TestSupport.RecordingAuditSink();
    private final TestSupport.MutableClock clock = new TestSupport.MutableClock(Instant.now().truncatedTo(ChronoUnit.SECONDS));
    private final List<Services> instances = List.of(new Services(), new Services());
    private UUID tenant;
    private UUID account;
    private final byte[] secret = Totp.newSecret(random);
    private final String password = UUID.randomUUID().toString();
    private int origins;

    /** Services d'une instance, sur la même base. */
    private final class Services {
        final RepositoryIamStore store = new RepositoryIamStore(() -> unit);
        final ThrottleStore throttle = new RepositoryThrottleStore(() -> unit, () -> key);
        final LoginService login = new LoginService(store, hasher, cipher, throttle, () -> Optional.of(audit), clock);
        final MfaService mfa = new MfaService(store, cipher, hasher, throttle, () -> Optional.of(audit), clock, random, "essai");
    }

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        Map<String, String> pool = Map.of("hibernate.connection.pool_size", "8");
        unit = IamPersistence.open(db.jdbcUrl(), db.user("iam"), db.password(), pool);
        adminUnit = IamPersistence.open(db.jdbcUrl(), db.user("admin"), db.password(), pool);
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        key = g.generateKey();
    }

    @AfterAll
    static void close() throws Exception {
        if (db != null) {
            unit.close();
            adminUnit.close();
            db.close();
        }
    }

    @BeforeEach
    void account() {
        Assumptions.assumeTrue(unavailable == null, unavailable);
        RepositoryIamStore admin = new RepositoryIamStore(() -> adminUnit);
        tenant = UUID.randomUUID();
        account = UUID.randomUUID();
        admin.createTenant(tenant, "essais-" + tenant.toString().substring(0, 8));
        admin.createAccount(new Account(tenant, account, "alice-" + tenant.toString().substring(0, 8),
                hasher.hash(PasswordPolicy.hashInput(password)), cipher.seal(account, secret), false, null, 0, List.of("clinicien"),
                "H1", ThrottlePolicy.State.CLEAR));
        assertTrue(admin.findAccount(tenant, account).isPresent());
    }

    private synchronized String origin() {
        return "2001:db8:" + Integer.toHexString(random.nextInt(0xffff)) + ":" + ++origins + "::1";
    }

    private boolean reauth(Services on, String totp) {
        return on.login.reauthenticate(tenant, account, password, totp, null, origin()) instanceof LoginService.Result.Success;
    }

    private String now(byte[] of) {
        return Totp.code(of, Totp.step(clock.instant()));
    }

    private String wrong(byte[] of) {
        long step = Totp.step(clock.instant());
        for (int i = 0; ; i++) {
            String code = "%06d".formatted(i);
            if (!Set.of(Totp.code(of, step - 1), Totp.code(of, step), Totp.code(of, step + 1)).contains(code)) {
                return code;
            }
        }
    }

    private long reasons(String reason) {
        return List.copyOf(audit.events).stream().filter(e -> reason.equals(e.reason())).count();
    }

    private long together(java.util.function.Predicate<Services> attempt) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<Boolean>> all = new ArrayList<>();
        for (int i = 0; i < BURST; i++) {
            Services on = instances.get(i % 2);
            all.add(pool.submit((Callable<Boolean>) () -> {
                go.await();
                return attempt.test(on);
            }));
        }
        go.countDown();
        long ok = 0;
        for (Future<Boolean> r : all) {
            ok += r.get() ? 1 : 0;
        }
        pool.shutdown();
        return ok;
    }

    private byte[] enroll() {
        assertTrue(instances.getFirst().mfa.enroll(tenant, account, clock.instant()).isPresent());
        return cipher.open(account, instances.getFirst().store.findAccount(tenant, account).orElseThrow().totpPendingEnc());
    }

    private boolean confirm(Services on, String code) {
        return on.mfa.confirm(tenant, account, clock.instant(), code).isPresent();
    }

    @Test
    @DisplayName("Ré-authentification : 16 codes faux ensemble, 5 vérifiés ; le bon attend, puis passe une seule fois")
    void reauthentication() throws Exception {
        String wrong = wrong(secret);
        assertEquals(0, together(on -> reauth(on, wrong)));
        assertEquals(5, reasons("bad_totp"));
        assertEquals(BURST - 5, reasons("locked"));
        assertFalse(reauth(instances.getFirst(), now(secret)), "attente en cours");
        clock.advance(Duration.ofSeconds(61));
        String code = now(secret);
        assertEquals(1, together(on -> reauth(on, code)), "un code TOTP ne sert qu'une fois");
    }

    @Test
    @DisplayName("Confirmation d'un second facteur : 16 codes faux ensemble, 5 vérifiés ; le bon passe une seule fois après l'attente")
    void confirmation() throws Exception {
        byte[] pending = enroll();
        String wrong = wrong(pending);
        assertEquals(0, together(on -> confirm(on, wrong)));
        assertEquals(5, reasons("enroll_refused"));
        assertEquals(BURST - 5, reasons("enroll_locked"));
        assertFalse(confirm(instances.getFirst(), now(pending)), "attente en cours");
        clock.advance(Duration.ofSeconds(61));
        String code = now(pending);
        assertEquals(1, together(on -> confirm(on, code)));
        assertFalse(reauth(instances.getFirst(), code), "code déjà utilisé");
    }
}
