-- =============================================================================
-- MedImage-Trust : données métier d'api, partie 6. Après V14__api_admin_keys_audit.sql.
-- PostgreSQL 18. Voir middleware/api/docs/schema.md.
--
--   1. clé de la plateforme : elle ancre les chaînes d'audit sans clé d'établissement ;
--   2. date du dernier export hors ligne de chaque KEK, jamais son contenu ;
--   3. recherche des fichiers chiffrés qu'aucune ligne ne désigne ;
--   4. deux types d'audit de plus.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.audit_chain_tenants()') IS NULL THEN
    RAISE EXCEPTION 'V15__api_platform_key_orphans_exports : V14__api_admin_keys_audit.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Clé de la plateforme. Même suite de kid que les établissements, donc aucun numéro commun.
--    La KEK est dans le magasin Elytron. Elle ne chiffre rien et ne signe aucune copie :
--    TenantKeyProvider ne connaît que kek_key. Lue par tous (la chaîne d'un établissement sans clé en
--    dépend), écrite dans une session de la plateforme seulement.
-- ---------------------------------------------------------------------------
CREATE TABLE platform_kek (
  kid         INTEGER     PRIMARY KEY CHECK (kid BETWEEN 1 AND 65535),
  public_key  BYTEA       NOT NULL UNIQUE CHECK (length(public_key) = 32),  -- ancrage de la chaîne de la plateforme
  status      TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  retired_at  TIMESTAMPTZ,
  exported_at TIMESTAMPTZ,
  CHECK ((status = 'retired') = (retired_at IS NOT NULL))
);
CREATE UNIQUE INDEX platform_kek_one_active ON platform_kek (status) WHERE status = 'active';
COMMENT ON TABLE platform_kek IS
  'Numéros des KEK de la plateforme (aucun octet de clé) : ancrage des chaînes sans clé d''établissement.';

ALTER TABLE platform_kek ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_kek FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_kek_read   ON platform_kek FOR SELECT USING (true);
CREATE POLICY platform_kek_insert ON platform_kek FOR INSERT
  WITH CHECK (public.medimage_current_tenant() = '00000000-0000-0000-0000-000000000000');
CREATE POLICY platform_kek_update ON platform_kek FOR UPDATE
  USING (public.medimage_current_tenant() = '00000000-0000-0000-0000-000000000000');

-- SECURITY DEFINER : voit les kid de tous les établissements (politique kek_key_deposit, V9).
CREATE FUNCTION platform_kek_check() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM public.kek_key k WHERE k.kid = NEW.kid) THEN
      RAISE EXCEPTION 'platform_kek : kid d''un etablissement' USING ERRCODE = '23505';
    END IF;
  ELSIF (NEW.kid, NEW.public_key, NEW.created_at) IS DISTINCT FROM (OLD.kid, OLD.public_key, OLD.created_at)
     OR (OLD.status = 'retired' AND NEW.status <> 'retired') THEN
    RAISE EXCEPTION 'platform_kek : une cle ne peut qu''etre retiree' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER platform_kek_guard BEFORE INSERT OR UPDATE ON platform_kek
  FOR EACH ROW EXECUTE FUNCTION platform_kek_check();
CREATE TRIGGER platform_kek_no_delete BEFORE DELETE ON platform_kek
  FOR EACH ROW EXECUTE FUNCTION api_forbid_change();
CREATE TRIGGER platform_kek_no_truncate BEFORE TRUNCATE ON platform_kek
  FOR EACH STATEMENT EXECUTE FUNCTION api_forbid_change();

-- ---------------------------------------------------------------------------
-- 2. Dernier export hors ligne. Écrit par kek_exported() seulement, pour tous les établissements dans
--    une seule transaction : l'archive contient toutes les KEK. Un kid inconnu fait tout refuser.
-- ---------------------------------------------------------------------------
ALTER TABLE kek_key ADD COLUMN exported_at TIMESTAMPTZ;
COMMENT ON COLUMN kek_key.exported_at IS 'Dernier export de cette KEK dans une archive hors ligne ; NULL : jamais exportée.';
-- api_owner est NOLOGIN ; ses autres fonctions filtrent elles-mêmes le tenant.
CREATE POLICY kek_key_exported      ON kek_key      FOR UPDATE TO api_owner USING (true) WITH CHECK (true);
CREATE POLICY platform_kek_exported ON platform_kek FOR UPDATE TO api_owner USING (true) WITH CHECK (true);

CREATE FUNCTION kek_exported(p_kids INTEGER[]) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_sites    INTEGER;
  v_platform INTEGER;
BEGIN
  UPDATE public.kek_key k SET exported_at = now() WHERE k.kid = ANY (p_kids);
  GET DIAGNOSTICS v_sites = ROW_COUNT;
  UPDATE public.platform_kek k SET exported_at = now() WHERE k.kid = ANY (p_kids);
  GET DIAGNOSTICS v_platform = ROW_COUNT;
  IF p_kids IS NULL OR v_sites + v_platform <> cardinality(p_kids) THEN
    RAISE EXCEPTION 'kek_exported : kid inconnu ou repete' USING ERRCODE = '22023';
  END IF;
  RETURN v_sites + v_platform;
END
$$;

-- ---------------------------------------------------------------------------
-- 3. Fichiers orphelins : parmi ces identifiants, ceux qu'aucune image, émission ni réception d'aucun
--    établissement ne désigne. L'appelant n'apprend rien d'un fichier désigné, sauf qu'il l'est.
--    platform_owner, sans connexion, ne lit que la colonne file_id : les fonctions d'api_owner
--    gardent leur vue limitée au tenant.
-- ---------------------------------------------------------------------------
GRANT SELECT (file_id) ON image, emission, reception TO platform_owner;
CREATE POLICY image_file_lookup     ON image     FOR SELECT TO platform_owner USING (true);
CREATE POLICY emission_file_lookup  ON emission  FOR SELECT TO platform_owner USING (true);
CREATE POLICY reception_file_lookup ON reception FOR SELECT TO platform_owner USING (true);

CREATE FUNCTION orphan_files(p_ids UUID[]) RETURNS SETOF UUID
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT f.id FROM unnest(p_ids) AS f(id)
   WHERE NOT EXISTS (SELECT 1 FROM public.image i WHERE i.file_id = f.id)
     AND NOT EXISTS (SELECT 1 FROM public.emission e WHERE e.file_id = f.id)
     AND NOT EXISTS (SELECT 1 FROM public.reception r WHERE r.file_id = f.id)
   ORDER BY f.id
$$;

-- ---------------------------------------------------------------------------
-- 4. Types ORPHAN_FILE et ORPHANS_CHECKED. La nouvelle liste contient l'ancienne.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_log DROP CONSTRAINT audit_log_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_type_check CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED','SERVICE_NOT_CONFIGURED','COPY_VIEWED','COPY_REFUSED',
               'EXCHANGE_CLOSED','CHAIN_ANCHORED','CHAIN_VERIFIED','ORIGINALS_CHECKED','ORPHAN_FILE','ORPHANS_CHECKED'));

-- ---------------------------------------------------------------------------
-- 5. Droits et propriété.
-- ---------------------------------------------------------------------------
REVOKE ALL ON platform_kek FROM PUBLIC;
GRANT SELECT ON platform_kek TO api_app, api_admin;
GRANT INSERT (kid, public_key), UPDATE (status, retired_at) ON platform_kek TO api_admin;
REVOKE ALL ON FUNCTION platform_kek_check(), kek_exported(INTEGER[]), orphan_files(UUID[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kek_exported(INTEGER[]) TO api_admin;
GRANT EXECUTE ON FUNCTION orphan_files(UUID[]) TO api_app;
ALTER TABLE platform_kek OWNER TO api_owner;
ALTER FUNCTION platform_kek_check()        OWNER TO api_owner;
ALTER FUNCTION kek_exported(INTEGER[])     OWNER TO api_owner;
ALTER FUNCTION orphan_files(UUID[])        OWNER TO platform_owner;
