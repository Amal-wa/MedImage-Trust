package tn.medimagetrust.store.outil;

import jakarta.persistence.EntityManagerFactory;
import org.wildfly.security.credential.store.CredentialStore;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.ElytronKeyProvider;
import tn.medimagetrust.store.ApiPersistence;
import tn.medimagetrust.store.ApiRepository;
import tn.medimagetrust.store.ApiRepository_;
import tn.medimagetrust.store.ClePubliqueEntity;
import tn.medimagetrust.store.EtablissementEntity;
import tn.medimagetrust.store.StatutCle;
import tn.medimagetrust.store.UsageCle;

import java.io.Console;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Outil serveur des clés d'un tenant ({@code scripts/prod/tenant-keys.sh}, appelé par {@code create-first-admin.sh}
 * ou seul). Jamais un point d'accès HTTP.
 *
 * <ul>
 *   <li>{@code --init --issuer-id <n> --etablissement <libellé>} : KEK du tenant (kid 1) créée dans le magasin
 *       Elytron si elle manque ; établissement et clés publiques {@code signature_w} et {@code ancrage_journal} du kid
 *       actif enregistrés s'ils manquent. Relancé, il ne change rien (idempotent).</li>
 *   <li>{@code --rotate} : rotation. Si les clés publiques du kid actif ne sont pas encore enregistrées (rotation
 *       interrompue), elles le sont, sans nouvelle KEK ; sinon KEK {@code kid + 1}, ses clés publiques enregistrées,
 *       et les clés propres précédentes passent à {@code remplacee} (elles restent connues : vérification des
 *       anciennes copies). Les anciennes KEK restent dans le magasin.</li>
 * </ul>
 * La KEK est tirée et écrite dans le magasin par {@link ElytronKeyProvider#creerKek} : jamais affichée, jamais sur une
 * ligne de commande. Seules les clés <b>publiques</b> vont en base, par le dépôt Jakarta Data, avec le compte
 * d'administration de la base (membre de {@code iam_admin}). Libellé du kid : {@code <issuer>.<kid>.<usage>}.
 * Codes de sortie : 0 fait ; 2 usage ; 3 refus (rien d'écrit en base).
 */
public final class TenantKeys {

    static final int FAIT = 0;
    static final int USAGE = 2;
    static final int REFUS = 3;

    private static final Pattern LIBELLE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._'-]{0,127}");
    /** Nom de tenant : même règle que la contrainte SQL de la table {@code tenant} (et que CreateAccount). */
    private static final Pattern TENANT_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}");
    private static final UUID PLATEFORME = new UUID(0, 0);
    private static final int ED25519_BRUTE = 32;

    private TenantKeys() {
    }

    /** Options validées. {@code init} : issuer et établissement présents ; {@code rotate} : absents. */
    record Options(String url, String dbUser, Path dbPasswordFile, Path magasin, UUID tenant, boolean init,
                   int issuerId, String etablissement, String tenantName) {

        Options(String url, String dbUser, Path dbPasswordFile, Path magasin, UUID tenant, boolean init,
                int issuerId, String etablissement) {
            this(url, dbUser, dbPasswordFile, magasin, tenant, init, issuerId, etablissement, null);
        }

        /** Même options, tenant résolu. */
        Options avecTenant(UUID t) {
            return new Options(url, dbUser, dbPasswordFile, magasin, t, init, issuerId, etablissement, null);
        }
    }

    /** Résultat : kid actif, clés publiques enregistrées par cet appel, KEK créée. */
    record Resultat(UUID tenant, int kid, int clesAjoutees, boolean kekCreee) {
    }

    static Optional<Options> options(String[] args) {
        Map<String, String> v = new LinkedHashMap<>();
        boolean init = false;
        boolean rotate = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--init" -> init = true;
                case "--rotate" -> rotate = true;
                case "--jdbc-url", "--db-user", "--db-password-file", "--keys-store", "--tenant", "--tenant-name",
                     "--issuer-id", "--etablissement" -> {
                    if (i + 1 >= args.length || v.putIfAbsent(args[i], args[i + 1]) != null) {
                        return Optional.empty();
                    }
                    i++;
                }
                default -> {
                    return Optional.empty();
                }
            }
        }
        if (init == rotate || !v.keySet().containsAll(List.of("--jdbc-url", "--db-user", "--db-password-file",
                "--keys-store")) || v.containsKey("--tenant") == v.containsKey("--tenant-name")) {
            return Optional.empty();
        }
        UUID tenant = null;
        String tenantName = v.get("--tenant-name");
        if (tenantName != null) {
            if (!TENANT_NAME.matcher(tenantName).matches()) {
                return Optional.empty();
            }
        } else {
            try {
                tenant = UUID.fromString(v.get("--tenant"));
            } catch (IllegalArgumentException e) {
                return Optional.empty();
            }
            if (!tenant.toString().equals(v.get("--tenant")) || tenant.equals(PLATEFORME)) {
                return Optional.empty();
            }
        }
        int issuer = 0;
        String etab = null;
        if (init) {
            String i = v.get("--issuer-id");
            etab = v.get("--etablissement");
            if (i == null || !i.matches("[1-9][0-9]{0,9}") || Long.parseLong(i) > Integer.MAX_VALUE
                    || etab == null || !LIBELLE.matcher(etab).matches()) {
                return Optional.empty();
            }
            issuer = Integer.parseInt(i);
        } else if (v.containsKey("--issuer-id") || v.containsKey("--etablissement")) {
            return Optional.empty();
        }
        return Optional.of(new Options(v.get("--jdbc-url"), v.get("--db-user"), Path.of(v.get("--db-password-file")),
                Path.of(v.get("--keys-store")), tenant, init, issuer, etab, tenantName));
    }

    /**
     * Déroulé, sans console : magasin ouvert en écriture, sessions de l'unité {@code api} sur le compte
     * d'administration.
     *
     * @throws IllegalStateException refus (établissement différent, tenant inconnu, magasin illisible)
     */
    static Resultat executer(CredentialStore magasin, DataSessions sessions, Options options) {
        Options o = options;
        if (o.tenant() == null) {
            // Transaction hors tenant métier (plateforme) : la table tenant n'a pas de sécurité au niveau des lignes.
            UUID t = sessions.inTransaction(PLATEFORME, s -> new ApiRepository_(s).tenantActifParNom(options.tenantName()))
                    .orElseThrow(() -> new IllegalStateException("Tenant inconnu ou suspendu"));
            o = o.avecTenant(t);
        }
        UUID tenant = o.tenant();
        Options opts = o;
        int kidAvant = ElytronKeyProvider.plusGrandKid(magasin, tenant);
        EtablissementEntity etab = sessions.inTransaction(tenant, s -> {
            ApiRepository r = new ApiRepository_(s);
            List<EtablissementEntity> e = r.etablissements();
            if (opts.init()) {
                if (e.isEmpty()) {
                    EtablissementEntity n = new EtablissementEntity(opts.issuerId(), opts.etablissement());
                    r.insert(n);
                    return n;
                }
                if (e.getFirst().issuerId() != opts.issuerId() || !e.getFirst().libelle().equals(opts.etablissement())) {
                    throw new IllegalStateException("Établissement déjà enregistré avec d'autres valeurs");
                }
            } else if (e.isEmpty()) {
                throw new IllegalStateException("Tenant sans établissement : lancer d'abord --init");
            }
            return e.getFirst();
        });
        boolean kekCreee = false;
        int kid = kidAvant;
        if (kid == 0) {
            if (!opts.init()) {
                throw new IllegalStateException("Tenant sans KEK : lancer d'abord --init");
            }
            kid = ElytronKeyProvider.creerKek(magasin, tenant);
            kekCreee = true;
        } else if (!opts.init() && clesEnregistrees(sessions, tenant, etab.issuerId(), kid)) {
            kid = ElytronKeyProvider.creerKek(magasin, tenant);
            kekCreee = true;
        }
        CryptoService crypto = new CryptoService(new ElytronKeyProvider(magasin, tenant));
        Map<UsageCle, byte[]> cles = new LinkedHashMap<>();
        cles.put(UsageCle.SIGNATURE_W, brute(crypto.publicKey(kid)));
        cles.put(UsageCle.ANCRAGE_JOURNAL, brute(crypto.logKeyPair(kid).getPublic()));
        int kidActif = kid;
        Instant maintenant = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        int ajoutees = sessions.inTransaction(tenant, s -> {
            ApiRepository r = new ApiRepository_(s);
            int n = 0;
            for (ClePubliqueEntity ancienne : r.clesPropresActives()) {
                if (ancienne.kid() != kidActif) {
                    // valide_au > valide_du (contrainte SQL), même pour une rotation dans la seconde.
                    Instant fin = maintenant.isAfter(ancienne.valideDu()) ? maintenant
                            : ancienne.valideDu().plusSeconds(1);
                    r.remplacerCle(ancienne.id(), fin);
                }
            }
            for (Map.Entry<UsageCle, byte[]> c : cles.entrySet()) {
                String libelle = libelle(etab.issuerId(), kidActif, c.getKey());
                Optional<ClePubliqueEntity> existante = r.cleParLibelle(libelle);
                if (existante.isPresent()) {
                    if (!Arrays.equals(existante.get().cle(), c.getValue())) {
                        throw new IllegalStateException("Clé publique enregistrée différente de la KEK du magasin");
                    }
                    continue;
                }
                r.insert(new ClePubliqueEntity(UUID.randomUUID(), libelle, kidActif, etab.issuerId(), etab.libelle(),
                        c.getKey().code(), c.getValue(), maintenant, null, StatutCle.ACTIVE.code(), null, null, true));
                n++;
            }
            return n;
        });
        return new Resultat(tenant, kid, ajoutees, kekCreee);
    }

    private static boolean clesEnregistrees(DataSessions sessions, UUID tenant, int issuer, int kid) {
        return sessions.inTransaction(tenant, s -> {
            ApiRepository r = new ApiRepository_(s);
            return Arrays.stream(UsageCle.values()).allMatch(u -> r.cleParLibelle(libelle(issuer, kid, u)).isPresent());
        });
    }

    /** Libellé public du kid : {@code <issuer>.<kid>.<usage>} (motif du contrat {@code ^[A-Za-z0-9._:-]{1,64}$}). */
    static String libelle(int issuer, int kid, UsageCle usage) {
        return issuer + "." + kid + "." + usage.code();
    }

    /** Clé Ed25519 brute (32 octets) : fin de l'encodage X.509 {@code SubjectPublicKeyInfo} (44 octets). */
    static byte[] brute(PublicKey cle) {
        byte[] x509 = cle.getEncoded();
        if (!"X.509".equals(cle.getFormat()) || x509 == null || x509.length != 44) {
            throw new IllegalStateException("Clé publique Ed25519 inattendue");
        }
        return Arrays.copyOfRange(x509, x509.length - ED25519_BRUTE, x509.length);
    }

    /** Mot de passe de la base : fichier 600 (POSIX), première ligne. */
    static char[] motDePasse(Path fichier) {
        try {
            PosixFileAttributeView posix = Files.getFileAttributeView(fichier, PosixFileAttributeView.class);
            if (posix != null) {
                Set<PosixFilePermission> ouverts = EnumSet.copyOf(posix.readAttributes().permissions());
                ouverts.retainAll(EnumSet.of(PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
                        PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
                        PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE));
                if (!ouverts.isEmpty()) {
                    throw new IllegalStateException("Fichier du mot de passe de la base : mode 600 attendu");
                }
            }
            String contenu = Files.readString(fichier, StandardCharsets.UTF_8);
            int fin = contenu.indexOf('\n');
            String ligne = (fin < 0 ? contenu : contenu.substring(0, fin)).strip();
            if (ligne.isEmpty()) {
                throw new IllegalStateException("Mot de passe de la base vide");
            }
            return ligne.toCharArray();
        } catch (IOException e) {
            throw new IllegalStateException("Fichier du mot de passe de la base illisible");
        }
    }

    public static void main(String[] args) {
        Console console = System.console();
        if (console == null) {
            System.exit(USAGE);
        }
        System.exit(run(console.writer(), args));
    }

    static int run(PrintWriter out, String[] args) {
        Optional<Options> parsed = options(args);
        if (parsed.isEmpty()) {
            out.println("Usage : --jdbc-url <url> --db-user <compte> --db-password-file <fichier 600> "
                    + "--keys-store <magasin Elytron> --tenant <uuid> "
                    + "(--init --issuer-id <entier > 0> --etablissement <libellé> | --rotate)");
            out.flush();
            return USAGE;
        }
        Options o = parsed.get();
        char[] mdp = null;
        try {
            mdp = motDePasse(o.dbPasswordFile());
            CredentialStore magasin = ElytronKeyProvider.ouvrir(o.magasin(), true);
            try (EntityManagerFactory emf = ApiPersistence.configuration(ApiPersistence.UNIT, ApiPersistence.ENTITIES)
                    .jdbcUrl(o.url())
                    .jdbcCredentials(o.dbUser(), new String(mdp))
                    .property("hibernate.connection.pool_size", "1")
                    .createEntityManagerFactory()) {
                Resultat r = executer(magasin, new DataSessions(() -> emf), o);
                out.println("Tenant " + r.tenant() + " : kid actif " + r.kid()
                        + (r.kekCreee() ? " (KEK créée dans le magasin)" : " (KEK déjà présente)")
                        + ", clés publiques ajoutées : " + r.clesAjoutees() + ".");
                out.flush();
                return FAIT;
            }
        } catch (IllegalStateException e) {
            out.println("Refus : " + e.getMessage() + ".");
            out.flush();
            return REFUS;
        } catch (RuntimeException e) {
            out.println("Refus : base ou magasin injoignable.");
            out.flush();
            return REFUS;
        } finally {
            if (mdp != null) {
                Arrays.fill(mdp, '\0');
            }
        }
    }
}
