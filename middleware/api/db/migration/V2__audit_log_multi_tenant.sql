-- =============================================================================
-- MedImage-Trust : plateforme multi-tenant (un tenant = un établissement) et journal
-- d'audit chaîné PAR tenant. Après V1__audit_log.sql. PostgreSQL 18.
-- Voir middleware/README.md (« Multi-tenant ») et middleware/api/docs/audit-schema.md.
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations (scripts/prod/activate.sh), jamais
-- à la main. Transaction : celle de Flyway (group=true : toutes les migrations d'un
-- déploiement ensemble). Une migration publiée sur main ne change plus jamais.
-- Côté iam, V5__iam_multi_tenant.sql exige la table tenant créée ici.
--
-- 1. Registre des tenants (table tenant), sans sécurité au niveau des lignes : il
--    ne contient que des identifiants opaques, un nom et un statut. Deux tenants
--    créés ici :
--      - la plateforme (UUID nul) : compteurs de ralentissement, événements
--        d'audit qui n'appartiennent à aucun établissement (rotation des clés,
--        jeton refusé avant d'en connaître le tenant). Jamais le tenant d'un
--        compte ni d'un jeton ;
--      - le tenant par défaut (legacy_default) : les lignes existantes lui sont
--        rattachées. C'est le « tid par défaut » de la phase 2, devenu un vrai
--        tenant ; l'exploitant le renomme.
-- 2. Tenant de session : medimage_current_tenant() lit le réglage
--    medimage.tenant_id, posé par l'application au début de chaque transaction
--    par set_config('medimage.tenant_id', <uuid>, true) (local à la transaction).
--    Réglage absent ou vide : NULL, donc aucune ligne visible (échec fermé).
-- 3. audit_log reçoit tenant_id (non nul), la clé (tenant_id, seq), et la
--    sécurité au niveau des lignes ENABLE + FORCE (le propriétaire y est soumis
--    aussi). Une chaîne par tenant : seq et prev_hash propres au tenant, et la
--    première entrée d'une chaîne a pour prev_hash audit_genesis(tenant) =
--    SHA-256("MIT-LOG-v1" ‖ 0x00 ‖ 0x00×32 ‖ '{"tid":"<uuid>"}'), comme
--    AuditChainFormat.genesis. Les lignes écrites avant cette migration forment
--    la chaîne historique du tenant par défaut, partie de la genèse à zéro
--    (tenant.legacy_chain) ; elle continue sans changement.
-- 4. La purge de rétention devient audit_purge_through(tenant, seq).
--
-- Défense en profondeur : la sécurité au niveau des lignes protège contre un
-- oubli de filtre dans l'application (niveau 1 : partitionnement Hibernate par
-- @TenantId). Elle ne protège pas contre une application compromise, qui choisit
-- son tenant de session. Aucun rôle d'application n'a BYPASSRLS (vérifié par
-- db/test/002_audit_log_multi_tenant_test.sql).
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.audit_log') IS NULL THEN
    RAISE EXCEPTION 'V2__audit_log_multi_tenant : V1__audit_log.sql absente' USING ERRCODE = '55000';
  END IF;
  IF to_regclass('public.tenant') IS NOT NULL THEN
    RAISE EXCEPTION 'V2__audit_log_multi_tenant : déjà appliquée (table tenant présente)' USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'platform_owner') THEN
    CREATE ROLE platform_owner NOLOGIN;   -- propriétaire du registre des tenants, sans connexion
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Registre des tenants.
-- ---------------------------------------------------------------------------
CREATE TABLE tenant (
  id             UUID        PRIMARY KEY,
  name           TEXT        NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
  status         TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  legacy_default BOOLEAN     NOT NULL DEFAULT false,   -- tenant des lignes antérieures au multi-tenant
  legacy_chain   BOOLEAN     NOT NULL DEFAULT false,   -- sa chaîne d'audit part de la genèse à zéro
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (id <> '00000000-0000-0000-0000-000000000000' OR (status = 'active' AND NOT legacy_default)),
  CHECK (legacy_default OR NOT legacy_chain)
);
CREATE UNIQUE INDEX tenant_one_legacy_default ON tenant (legacy_default) WHERE legacy_default;

COMMENT ON TABLE tenant IS
  'Tenants (établissements) : identifiant opaque, nom, statut. L''UUID nul est la plateforme (jamais un compte).';

INSERT INTO tenant (id, name, status) VALUES ('00000000-0000-0000-0000-000000000000', 'plateforme', 'active');
INSERT INTO tenant (id, name, status, legacy_default, legacy_chain)
  VALUES (gen_random_uuid(), 'etablissement-par-defaut', 'active', true, EXISTS (SELECT 1 FROM audit_log));

-- ---------------------------------------------------------------------------
-- 2. Tenant de session (NULL si non réglé : aucune ligne visible).
-- ---------------------------------------------------------------------------
CREATE FUNCTION medimage_current_tenant() RETURNS UUID
LANGUAGE sql STABLE PARALLEL SAFE
AS $$ SELECT NULLIF(pg_catalog.current_setting('medimage.tenant_id', true), '')::uuid $$;

COMMENT ON FUNCTION medimage_current_tenant() IS
  'current_setting(''medimage.tenant_id'')::uuid ; NULL si le réglage est absent ou vide (échec fermé).';

-- Genèse de la chaîne d'audit d'un tenant (même formule que AuditChainFormat.genesis).
CREATE FUNCTION audit_genesis(p_tenant UUID) RETURNS BYTEA
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$
  SELECT pg_catalog.sha256(pg_catalog.convert_to('MIT-LOG-v1', 'UTF8') || '\x00'::bytea
         || pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')
         || pg_catalog.convert_to('{"tid":"' || p_tenant::text || '"}', 'UTF8'))
$$;

-- ---------------------------------------------------------------------------
-- 3. audit_log : colonne tenant_id. Les lignes existantes reçoivent le tenant par
--    défaut par la valeur par défaut de la colonne (aucun UPDATE : le trigger
--    d'ajout seul le refuserait), puis la valeur par défaut est retirée.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
  EXECUTE format('ALTER TABLE public.audit_log ADD COLUMN tenant_id UUID NOT NULL DEFAULT %L',
                 (SELECT id FROM public.tenant WHERE legacy_default));
END
$$;
ALTER TABLE audit_log ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE audit_log DROP CONSTRAINT audit_log_pkey;
ALTER TABLE audit_log ADD PRIMARY KEY (tenant_id, seq);  -- unicité par tenant : écritures concurrentes refusées
ALTER TABLE audit_log ADD CONSTRAINT audit_log_tenant_fk FOREIGN KEY (tenant_id) REFERENCES tenant (id);

COMMENT ON TABLE audit_log IS
  'Journal chaîné en ajout seul, une chaîne par tenant. entry_hash = SHA-256("MIT-LOG-v1" || 0x00 || prev_hash || '
  'JCS({actor,corr,digest,resource,result,seq,ts,type})) ; prev_hash(1) = audit_genesis(tenant_id).';

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_log_tenant ON audit_log
  USING (tenant_id = medimage_current_tenant())
  WITH CHECK (tenant_id = medimage_current_tenant());

-- Trigger d'insertion : même contrôle qu'en 001, par tenant. La ligne doit être du tenant de session (refus
-- 42501 sinon, y compris pour un superutilisateur, que la sécurité au niveau des lignes ne retient pas).
CREATE OR REPLACE FUNCTION audit_log_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  head_seq  BIGINT;
  head_hash BYTEA;
  canon     TEXT;
  expected  BYTEA;
BEGIN
  IF NEW.tenant_id IS NULL OR NEW.tenant_id IS DISTINCT FROM public.medimage_current_tenant() THEN
    RAISE EXCEPTION 'audit_log : tenant de la ligne different du tenant de session'
      USING ERRCODE = '42501';
  END IF;

  -- Sérialise les écritures d'un même tenant : deux transactions ne peuvent pas lire la même tête.
  PERFORM pg_advisory_xact_lock(hashtext('medimage.audit_log:' || NEW.tenant_id::text));

  SELECT a.seq, a.entry_hash INTO head_seq, head_hash
    FROM public.audit_log a WHERE a.tenant_id = NEW.tenant_id ORDER BY a.seq DESC LIMIT 1;

  IF NOT FOUND THEN
    IF NEW.seq <> 1 OR NEW.prev_hash <> public.audit_genesis(NEW.tenant_id) THEN
      RAISE EXCEPTION 'audit_log : la premiere entree d''un tenant doit etre seq=1 et prev_hash=genese du tenant'
        USING ERRCODE = '23505';
    END IF;
  ELSIF NEW.seq <> head_seq + 1 OR NEW.prev_hash <> head_hash THEN
    RAISE EXCEPTION 'audit_log : entree hors chaine (tete deja avancee)'
      USING ERRCODE = '23505';
  END IF;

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

-- ---------------------------------------------------------------------------
-- 4. Purge de rétention par tenant. SECURITY DEFINER (audit_owner, soumis à la
--    sécurité au niveau des lignes : FORCE) : le tenant visé est posé le temps de
--    la purge, puis le réglage de l'appelant est rétabli. Un préfixe seulement,
--    jamais la tête de la chaîne du tenant.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_purge_through(p_tenant UUID, p_seq BIGINT) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  previous TEXT := current_setting('medimage.tenant_id', true);
  head_seq BIGINT;
  n        BIGINT;
BEGIN
  IF p_tenant IS NULL THEN
    RAISE EXCEPTION 'audit_purge_through : tenant requis' USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('medimage.tenant_id', p_tenant::text, true);
  SELECT max(a.seq) INTO head_seq FROM public.audit_log a WHERE a.tenant_id = p_tenant;
  IF head_seq IS NULL OR p_seq IS NULL OR p_seq >= head_seq THEN
    RAISE EXCEPTION 'audit_purge_through : la tete du journal ne peut pas etre purgee'
      USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('medimage.audit_purge', 'on', true);
  DELETE FROM public.audit_log WHERE tenant_id = p_tenant AND seq <= p_seq;
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM set_config('medimage.audit_purge', 'off', true);
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
  RETURN n;
END
$$;

-- Le DELETE n'est accepté que depuis la nouvelle fonction (même règle qu'en 001).
CREATE OR REPLACE FUNCTION audit_log_guard_delete() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  purge_owner NAME;
BEGIN
  SELECT r.rolname INTO purge_owner
    FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
   WHERE p.oid = 'public.audit_purge_through(uuid,bigint)'::regprocedure;
  IF coalesce(current_setting('medimage.audit_purge', true), '') <> 'on'
     OR purge_owner IS NULL OR current_user <> purge_owner THEN
    RAISE EXCEPTION 'audit_log : DELETE direct interdit (utiliser audit_purge_through)'
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END
$$;

DROP FUNCTION audit_purge_through(BIGINT);

-- ---------------------------------------------------------------------------
-- Droits. Le registre est lisible par le service d'audit (parcours des chaînes) ;
-- iam reçoit ses droits dans iam/db/migration/V5__iam_multi_tenant.sql.
-- ---------------------------------------------------------------------------
REVOKE ALL ON tenant FROM PUBLIC;
GRANT SELECT ON tenant TO audit_maint_role;
GRANT REFERENCES ON tenant TO audit_owner;

REVOKE ALL ON FUNCTION audit_purge_through(UUID, BIGINT) FROM PUBLIC;
GRANT  EXECUTE ON FUNCTION audit_purge_through(UUID, BIGINT) TO audit_maint_role;  -- jamais à app_role

ALTER TABLE    tenant                            OWNER TO platform_owner;
ALTER FUNCTION medimage_current_tenant()         OWNER TO platform_owner;
ALTER FUNCTION audit_genesis(UUID)               OWNER TO platform_owner;
ALTER FUNCTION audit_log_check_insert()          OWNER TO audit_owner;
ALTER FUNCTION audit_log_guard_delete()          OWNER TO audit_owner;
ALTER FUNCTION audit_purge_through(UUID, BIGINT) OWNER TO audit_owner;
