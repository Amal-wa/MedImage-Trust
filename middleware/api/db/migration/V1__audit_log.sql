-- =============================================================================
-- MedImage-Trust : journal d'audit en AJOUT SEUL (SEC07, SEC09, SEC-R04)
-- Package Java associé : tn.medimagetrust.audit (AuditStore, AuditPurgeStore)
-- PostgreSQL >= 14 (sha256() natif). Voir middleware/api/docs/audit-schema.md.
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations (scripts/prod/activate.sh), jamais
-- à la main. Transaction : celle de Flyway (group=true : toutes les migrations d'un
-- déploiement ensemble). Une migration publiée sur main ne change plus jamais.
-- La table et les fonctions sont ensuite transférées au rôle "audit_owner", créé
-- sans connexion (NOLOGIN) : aucun compte ne se connecte en propriétaire.
--
-- Garanties, de la plus faible à la plus forte :
--   1. Droits : app_role n'a que INSERT et SELECT. Ni UPDATE, ni DELETE, ni TRUNCATE.
--   2. Triggers : UPDATE et TRUNCATE sont refusés à tout rôle ; DELETE n'est accepté
--      que depuis audit_purge_through() (drapeau de transaction ET current_user =
--      propriétaire de la fonction). Limite : un superutilisateur, ou le rôle des
--      migrations (membre de audit_owner pour lui transférer les objets), peut prendre le
--      rôle audit_owner ou désactiver les triggers ; seule la garantie 4 le détecte.
--   3. Chaîne vérifiée par la base : un INSERT n'est accepté que si seq = tête + 1,
--      prev_hash = condensat de la tête, et entry_hash recalculé = entry_hash fourni
--      (même formule que AuditChain.java). Une application compromise ne peut donc
--      pas insérer une ligne hors chaîne.
--   4. Hors base : ancrage quotidien signé Ed25519 (AnchorService) : détecte une
--      réécriture complète de la chaîne par quelqu'un qui contrôle la base.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- Rôles (sans mot de passe ni connexion : les comptes de connexion sont créés
-- à l'installation et jamais versionnés ; aucun secret dans ce fichier).
-- ---------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_role') THEN
    CREATE ROLE app_role NOLOGIN;          -- WAR api : écrit et lit le journal
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_maint_role') THEN
    CREATE ROLE audit_maint_role NOLOGIN;  -- service d'audit : purge de rétention
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_owner') THEN
    CREATE ROLE audit_owner NOLOGIN;       -- propriétaire de la table et des fonctions, sans connexion
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Table. Les CHECK reprennent exactement les listes blanches de AuditEvent.java
-- (acteur et ressource [A-Za-z0-9._:-]{1,64}, corrélation [A-Za-z0-9-]{1,64}, les
-- mêmes que core ; condensat hex minuscule ; AuditIdentifiersSyncTest) et
-- les énumérations EventType / Result : la base refuse ce que Java refuse.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_log (
  seq        BIGINT PRIMARY KEY CHECK (seq >= 1),          -- l'unicité fait échouer les écritures concurrentes
  ts_ms      BIGINT NOT NULL   CHECK (ts_ms >= 0),         -- millisecondes UTC depuis 1970
  type       TEXT   NOT NULL   CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED')),
  actor      TEXT   NOT NULL   CHECK (actor    ~ '^[A-Za-z0-9._:-]{1,64}$'),
  resource   TEXT   NOT NULL   CHECK (resource ~ '^[A-Za-z0-9._:-]{1,64}$'),
  result     TEXT   NOT NULL   CHECK (result IN ('SUCCESS','FAILURE','DENIED')),
  corr       TEXT   NOT NULL   CHECK (corr     ~ '^[A-Za-z0-9-]{1,64}$'),
  digest     TEXT   NOT NULL   DEFAULT '' CHECK (digest = '' OR digest ~ '^[0-9a-f]{64}$'),
  prev_hash  BYTEA  NOT NULL   CHECK (length(prev_hash)  = 32),
  entry_hash BYTEA  NOT NULL   CHECK (length(entry_hash) = 32)
);

COMMENT ON TABLE audit_log IS
  'Journal chaîné en ajout seul. entry_hash = SHA-256("MIT-LOG-v1" || 0x00 || prev_hash || JCS({actor,corr,digest,resource,result,seq,ts,type})).';

-- ---------------------------------------------------------------------------
-- Trigger 1 : INSERT accepté seulement s'il prolonge la chaîne et si le hash est exact.
-- Erreur 23505 (unique_violation) : c'est le SQLState que le code Java traduit en
-- AuditConflictException (docs/audit.md). Hash faux : 23514 (check_violation).
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_log_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  head_seq  BIGINT;
  head_hash BYTEA;
  canon     TEXT;
  expected  BYTEA;
BEGIN
  -- Sérialise les écritures : deux transactions ne peuvent pas lire la même tête.
  PERFORM pg_advisory_xact_lock(hashtext('medimage.audit_log'));

  SELECT a.seq, a.entry_hash INTO head_seq, head_hash
    FROM public.audit_log a ORDER BY a.seq DESC LIMIT 1;

  IF NOT FOUND THEN
    IF NEW.seq <> 1 OR NEW.prev_hash <> '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea THEN
      RAISE EXCEPTION 'audit_log : la premiere entree doit etre seq=1 et prev_hash=genese'
        USING ERRCODE = '23505';
    END IF;
  ELSIF NEW.seq <> head_seq + 1 OR NEW.prev_hash <> head_hash THEN
    RAISE EXCEPTION 'audit_log : entree hors chaine (tete deja avancee)'
      USING ERRCODE = '23505';
  END IF;

  -- Forme canonique JCS : clés triées, entiers sans zéro de tête, valeurs déjà limitées
  -- par les CHECK à [A-Za-z0-9._:-] (aucun caractère à échapper).
  canon := '{"actor":"'    || NEW.actor    || '"'
        || ',"corr":"'     || NEW.corr     || '"'
        || ',"digest":"'   || NEW.digest   || '"'
        || ',"resource":"' || NEW.resource || '"'
        || ',"result":"'   || NEW.result   || '"'
        || ',"seq":'       || NEW.seq::text
        || ',"ts":'        || NEW.ts_ms::text
        || ',"type":"'     || NEW.type     || '"}';

  expected := sha256(
      convert_to('MIT-LOG-v1', 'UTF8') || '\x00'::bytea || NEW.prev_hash || convert_to(canon, 'UTF8'));

  IF expected <> NEW.entry_hash THEN
    RAISE EXCEPTION 'audit_log : entry_hash incorrect'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER audit_log_insert_guard
  BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_check_insert();

-- ---------------------------------------------------------------------------
-- Trigger 2 : UPDATE interdit pour tous. Trigger 3 : TRUNCATE interdit pour tous.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_log_forbid() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  RAISE EXCEPTION 'audit_log est en ajout seul : % interdit', TG_OP
    USING ERRCODE = '42501';  -- insufficient_privilege
END
$$;

CREATE TRIGGER audit_log_no_update
  BEFORE UPDATE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_forbid();

CREATE TRIGGER audit_log_no_truncate
  BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_forbid();

-- ---------------------------------------------------------------------------
-- Trigger 4 : DELETE uniquement depuis audit_purge_through(). Deux conditions :
--   - le drapeau local à la transaction, posé par la fonction ;
--   - current_user = propriétaire de audit_purge_through (audit_owner) : c'est le
--     cas dans la fonction (SECURITY DEFINER), pas pour un DELETE direct.
-- Le drapeau seul ne suffit pas : n'importe quelle session peut le poser par
-- SET LOCAL. Un DELETE direct est refusé, drapeau posé ou non.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_log_guard_delete() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  purge_owner NAME;
BEGIN
  -- Si la fonction de purge n'existe plus, le transtypage échoue : refus (échec fermé).
  SELECT r.rolname INTO purge_owner
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
   WHERE p.oid = 'public.audit_purge_through(bigint)'::regprocedure;
  IF coalesce(current_setting('medimage.audit_purge', true), '') <> 'on'
     OR purge_owner IS NULL OR current_user <> purge_owner THEN
    RAISE EXCEPTION 'audit_log : DELETE direct interdit (utiliser audit_purge_through)'
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END
$$;

CREATE TRIGGER audit_log_delete_guard
  BEFORE DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_guard_delete();

-- ---------------------------------------------------------------------------
-- Purge de rétention (AuditPurgeStore.purgeThrough). Supprime seulement un PRÉFIXE
-- du journal et jamais la tête : la chaîne restante reste vérifiable à partir de
-- l'ancrage conservé (RetentionService). SECURITY DEFINER : le rôle de maintenance
-- n'a aucun droit DELETE sur la table, seulement le droit d'appeler cette fonction.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_purge_through(p_seq BIGINT) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  head_seq BIGINT;
  n        BIGINT;
BEGIN
  SELECT max(a.seq) INTO head_seq FROM public.audit_log a;
  IF head_seq IS NULL OR p_seq IS NULL OR p_seq >= head_seq THEN
    RAISE EXCEPTION 'audit_purge_through : la tete du journal ne peut pas etre purgee'
      USING ERRCODE = '22023';  -- invalid_parameter_value
  END IF;
  PERFORM set_config('medimage.audit_purge', 'on', true);   -- local à la transaction
  DELETE FROM public.audit_log WHERE seq <= p_seq;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM set_config('medimage.audit_purge', 'off', true);
  RETURN n;
END
$$;

-- ---------------------------------------------------------------------------
-- Droits
-- ---------------------------------------------------------------------------
REVOKE ALL ON audit_log FROM PUBLIC;
GRANT  SELECT, INSERT ON audit_log TO app_role;           -- SEC09 : ni UPDATE ni DELETE
GRANT  SELECT          ON audit_log TO audit_maint_role;  -- le service d'audit lit pour vérifier

REVOKE ALL ON FUNCTION audit_purge_through(BIGINT) FROM PUBLIC;
GRANT  EXECUTE ON FUNCTION audit_purge_through(BIGINT) TO audit_maint_role;  -- jamais à app_role

-- ---------------------------------------------------------------------------
-- Propriété : tout passe à audit_owner (NOLOGIN). Le compte d'installation ne
-- reste pas propriétaire et ne doit pas être membre de audit_owner.
-- ---------------------------------------------------------------------------
ALTER TABLE    audit_log                   OWNER TO audit_owner;
ALTER FUNCTION audit_log_check_insert()    OWNER TO audit_owner;
ALTER FUNCTION audit_log_forbid()          OWNER TO audit_owner;
ALTER FUNCTION audit_log_guard_delete()    OWNER TO audit_owner;
ALTER FUNCTION audit_purge_through(BIGINT) OWNER TO audit_owner;
