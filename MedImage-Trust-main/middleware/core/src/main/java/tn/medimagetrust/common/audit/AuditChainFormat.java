package tn.medimagetrust.common.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Format de la chaîne d'audit (table {@code audit_log}), pour les écrivains qui ne sont pas dans api (iam).
 *
 * <pre>
 *   entry_hash = SHA-256( "MIT-LOG-v1" ‖ 0x00 ‖ prev_hash(32) ‖ canonique )
 *   canonique  = JCS({actor, corr, digest, resource, result, seq, ts, type})
 *   genèse(t)  = SHA-256( "MIT-LOG-v1" ‖ 0x00 ‖ 0x00×32 ‖ JCS({tid: t}) )
 * </pre>
 *
 * <p><b>Une chaîne par tenant</b> (phase 3, {@code api/db/migration/V2__audit_log_multi_tenant.sql}) : {@code seq} et
 * {@code prev_hash} sont ceux du tenant ({@code seq} recommence à 1, {@code prev_hash} de la première entrée =
 * {@link #genesis(UUID) genèse du tenant}). La formule d'une entrée ne change pas ; le tenant est lié à toute sa
 * chaîne par la genèse, dérivée de son identifiant : une entrée ou une chaîne déplacée vers un autre tenant ne s'y
 * enchaîne pas. Un établissement vérifie donc son propre journal sans lire celui des autres. Seule exception : la
 * chaîne historique (tenant unique, écrite avant la migration et rattachée au tenant par défaut) commence à
 * {@link #GENESIS} ; les vecteurs {@code audit_hash_vectors.tsv} en sont le cas d'école.</p>
 *
 * <p><b>Seule implémentation Java du format</b> : {@code tn.medimagetrust.audit.AuditChain} (api) l'appelle (règle
 * ArchUnit 4 : {@code audit} ne dépend que de {@code crypto} et de {@code common.audit}), iam aussi
 * ({@code RepositoryAuditSink}). Même octet pour octet que le trigger {@code audit_log_check_insert}
 * ({@code api/db/migration/V1__audit_log.sql}), prouvé par les vecteurs communs {@code api/db/test/audit_hash_vectors.tsv},
 * relus par {@code AuditChainFormatTest} (core), {@code AuditHashVectorsTest} (api) et le test SQL.</p>
 *
 * <p>Les valeurs sont limitées par liste blanche (mêmes listes que le {@code CHECK} SQL) : aucun caractère à échapper,
 * donc la forme JCS est la concaténation ci-dessous (clés triées, entiers sans zéro de tête). Une valeur hors liste
 * lève {@link IllegalArgumentException} : l'écriture est refusée, jamais « nettoyée ».</p>
 *
 * <p>Correspondance des types communs vers les types de la chaîne : définie ici seulement ; {@code api.rest.AuditChainSink}
 * l'utilise (chaque nom est un {@code EventType} d'api, prouvé par {@code AuditChainMappingSyncTest}).</p>
 */
public final class AuditChainFormat {

    /**
     * {@code prev_hash} de la première entrée de la chaîne historique à tenant unique (avant la phase 3) ; une
     * chaîne de tenant commence à {@link #genesis(UUID)}.
     */
    public static final byte[] GENESIS = new byte[32];

    private static final byte[] LABEL = "MIT-LOG-v1".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern ACTOR = Pattern.compile("[A-Za-z0-9._:-]{1,64}");
    private static final Pattern RESOURCE = Pattern.compile("[A-Za-z0-9._:-]{1,64}");
    private static final Pattern CORRELATION = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern TYPE = Pattern.compile("[A-Z_]{1,40}");
    private static final Pattern RESULT = Pattern.compile("SUCCESS|FAILURE|DENIED");
    private static final Pattern DIGEST = Pattern.compile("|[0-9a-f]{64}");

    private AuditChainFormat() {
    }

    /**
     * Champs d'une entrée de la chaîne.
     *
     * @param seq      numéro d'ordre (1 pour la première entrée)
     * @param tsMillis horodatage en millisecondes UTC
     * @param type     type de la chaîne ({@code EventType} d'api, par son nom)
     * @param actor    acteur
     * @param resource ressource
     * @param result   {@code SUCCESS}, {@code FAILURE} ou {@code DENIED}
     * @param corr     identifiant de corrélation
     * @param digest   condensat SHA-256 hexadécimal minuscule, ou chaîne vide
     */
    public record Entry(long seq, long tsMillis, String type, String actor, String resource, String result,
                        String corr, String digest) {
        public Entry {
            if (seq < 1 || tsMillis < 0) {
                throw new IllegalArgumentException("Entrée d'audit invalide");
            }
            require(TYPE, type);
            require(ACTOR, actor);
            require(RESOURCE, resource);
            require(RESULT, result);
            require(CORRELATION, corr);
            digest = digest == null ? "" : digest;
            require(DIGEST, digest);
        }
    }

    /** Entrée de la chaîne pour un événement commun : type, résultat et ressource selon la correspondance d'api. */
    public static Entry entryFor(long seq, AuditEvent event) {
        Objects.requireNonNull(event, "event");
        return new Entry(seq, event.timestamp().toEpochMilli(), chainType(event), event.actor(), chainResource(event),
                chainResult(event), event.correlationId(), "");
    }

    /**
     * {@code prev_hash} de la première entrée de la chaîne du tenant : SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ 0x00×32 ‖
     * {@code {"tid":"<uuid>"}}), identifiant en forme canonique minuscule (même texte que {@code uuid::text}).
     */
    public static byte[] genesis(UUID tenant) {
        Objects.requireNonNull(tenant, "tenant");
        return entryHash(GENESIS, ("{\"tid\":\"" + tenant + "\"}").getBytes(StandardCharsets.UTF_8));
    }

    /** Forme canonique JCS de l'entrée (UTF-8). */
    public static byte[] canonical(Entry e) {
        String json = "{\"actor\":\"" + e.actor() + "\""
                + ",\"corr\":\"" + e.corr() + "\""
                + ",\"digest\":\"" + e.digest() + "\""
                + ",\"resource\":\"" + e.resource() + "\""
                + ",\"result\":\"" + e.result() + "\""
                + ",\"seq\":" + e.seq()
                + ",\"ts\":" + e.tsMillis()
                + ",\"type\":\"" + e.type() + "\"}";
        return json.getBytes(StandardCharsets.UTF_8);
    }

    /** Étiquette de domaine du journal (copie) : {@code "MIT-LOG-v1"}, aussi utilisée par les ancrages d'api. */
    public static byte[] label() {
        return LABEL.clone();
    }

    /** {@code entry_hash = SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ prev ‖ canonique)}. */
    public static byte[] entryHash(byte[] prevHash, Entry e) {
        return entryHash(prevHash, canonical(e));
    }

    /** {@code entry_hash} d'une forme canonique déjà calculée. */
    public static byte[] entryHash(byte[] prevHash, byte[] canonical) {
        if (prevHash == null || prevHash.length != 32 || canonical == null) {
            throw new IllegalArgumentException("prev_hash de 32 octets requis");
        }
        MessageDigest sha;
        try {
            sha = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 indisponible");
        }
        sha.update(LABEL);
        sha.update((byte) 0x00);
        sha.update(prevHash);
        sha.update(canonical);
        return sha.digest();
    }

    /** Type de la chaîne d'un type commun (nom d'un {@code EventType} d'api). */
    public static String chainType(AuditEvent e) {
        return switch (e.type()) {
            case LOGIN_SUCCESS -> "AUTH_SUCCESS";
            case LOGIN_FAILURE, MFA_FAILURE, LOGIN_REFUSED, TOKEN_REFUSED -> "AUTH_FAILURE";
            case TOKEN_REVOKED -> "LOGOUT";
            case PRIVILEGE_CHANGE, ACCOUNT_ADMIN -> "ROLE_CHANGE";
            case SAME_ORIGIN_ACTIVATION -> "ALERT_RAISED";
            case EMISSION -> "COPY_ISSUED";
            case EMISSION_DEGRADED -> "COPY_ISSUED_DEGRADED";
            case DOWNLOAD -> "COPY_DOWNLOADED";
            case COPY_PREVIEW -> "COPY_VIEWED";
            case INTEGRITY_FAILURE -> "ORIGINAL_HASH_MISMATCH";
            case SERVICE_NOT_CONFIGURED -> "SERVICE_NOT_CONFIGURED";
            case VERIFICATION -> "VERIFICATION_PERFORMED";
            case EXTRACTION -> e.outcome() == AuditOutcome.FAILURE ? "EXTRACTION_DENIED" : "EXTRACTION_PERFORMED";
            case ANALYSIS -> "COPY_ANALYZED";
            case RESEARCH_EXPORT -> e.outcome() == AuditOutcome.FAILURE ? "RESEARCH_EXPORT_REFUSED" : "RESEARCH_EXPORT";
            case ACCESS_DENIED, AUTH_TOKEN_REJECTED, REAUTH_REQUIRED -> "ACCESS_DENIED";
            case SUSPICIOUS_FILE, IMPORT -> e.outcome() == AuditOutcome.FAILURE ? "FILE_REJECTED" : "FILE_IMPORTED";
            case KEY_ROTATION -> "KEY_ROTATION";
            case RONI_VALIDATED -> "ROI_VALIDATED";
            case RONI_REFUSED -> "ROI_REFUSED";
        };
    }

    /** Résultat de la chaîne : refus d'accès ou d'extraction du lien en {@code DENIED}, autres échecs en {@code FAILURE}. */
    public static String chainResult(AuditEvent e) {
        if (e.outcome() == AuditOutcome.SUCCESS) {
            return "SUCCESS";
        }
        return switch (e.type()) {
            case ACCESS_DENIED, AUTH_TOKEN_REJECTED, REAUTH_REQUIRED, EXTRACTION -> "DENIED";
            default -> "FAILURE";
        };
    }

    /** {@code TYPE:ressource} ou {@code TYPE:motif} : le type commun exact reste dans la chaîne. */
    public static String chainResource(AuditEvent e) {
        return e.type().name() + ":" + (e.resource() != null ? e.resource() : e.reason());
    }

    private static void require(Pattern pattern, String value) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw new IllegalArgumentException("Champ d'audit invalide");
        }
    }
}
