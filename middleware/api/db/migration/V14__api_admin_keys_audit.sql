-- =============================================================================
-- MedImage-Trust : données métier d'api, partie 5. Après V13__iam_roles_version.sql.
-- PostgreSQL 18. Voir middleware/api/docs/schema.md.
--
--   1. politique de l'établissement modifiée par son administrateur ;
--   2. nouvelle clé et rotation, demandées par le responsable sécurité ;
--   3. révocation d'un kid par le responsable sécurité ;
--   4. liste des chaînes d'audit à ancrer et à vérifier chaque jour ;
--   5. index de lecture du journal ; trois types d'audit de plus.
--
-- api_app ne reçoit AUCUN droit d'écriture sur tenant_policy, kek_key ni signing_key : seulement
-- des fonctions étroites. Chacune écrit son événement d'audit dans la même transaction que le
-- changement : l'un n'existe jamais sans l'autre.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.iam_roles_version()') IS NULL THEN
    RAISE EXCEPTION 'V14__api_admin_keys_audit : V13__iam_roles_version.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Politique de l'établissement. Liste fermée de réglages ; une valeur inchangée n'écrit rien.
--    L'alerte A5 est écrite ici : aucune panne ne peut la séparer du changement.
-- ---------------------------------------------------------------------------
CREATE FUNCTION tenant_policy_set(p_key TEXT, p_value BOOLEAN, p_actor TEXT, p_corr TEXT) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  p        public.tenant_policy%ROWTYPE;
  v_old    BOOLEAN;
BEGIN
  IF v_tenant IS NULL OR p_key IS NULL OR p_value IS NULL THEN
    RAISE EXCEPTION 'tenant_policy_set : valeur absente' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.tenant_policy (tenant_id, degraded_emission_allowed) VALUES (v_tenant, false)
    ON CONFLICT (tenant_id) DO NOTHING;
  SELECT * INTO STRICT p FROM public.tenant_policy t WHERE t.tenant_id = v_tenant FOR UPDATE;
  v_old := CASE p_key
             WHEN 'degraded_emission_allowed'  THEN p.degraded_emission_allowed
             WHEN 'second_person_required'     THEN p.second_person_required
             WHEN 'burned_in_emission_allowed' THEN p.burned_in_emission_allowed
             WHEN 'reject_unmarked_copies'     THEN p.reject_unmarked_copies
           END;
  IF v_old IS NULL THEN
    RAISE EXCEPTION 'tenant_policy_set : reglage inconnu' USING ERRCODE = '22023';
  END IF;
  IF v_old = p_value THEN
    RETURN false;
  END IF;
  PERFORM public.audit_append(v_tenant, 'ROLE_CHANGE', p_actor,
    'policy_' || p_key || CASE WHEN p_value THEN '_on' ELSE '_off' END, 'SUCCESS', p_corr);
  PERFORM public.audit_append(v_tenant, 'ALERT_RAISED', 'system', 'A5', 'SUCCESS', p_corr);
  UPDATE public.tenant_policy t
     SET degraded_emission_allowed  = CASE WHEN p_key = 'degraded_emission_allowed'  THEN p_value ELSE t.degraded_emission_allowed END,
         second_person_required     = CASE WHEN p_key = 'second_person_required'     THEN p_value ELSE t.second_person_required END,
         burned_in_emission_allowed = CASE WHEN p_key = 'burned_in_emission_allowed' THEN p_value ELSE t.burned_in_emission_allowed END,
         reject_unmarked_copies     = CASE WHEN p_key = 'reject_unmarked_copies'     THEN p_value ELSE t.reject_unmarked_copies END,
         updated_at = now()
   WHERE t.tenant_id = v_tenant;
  RETURN true;
END
$$;

-- ---------------------------------------------------------------------------
-- 2. Nouvelle clé, en deux temps. Le serveur réserve un kid, pose la KEK dans son magasin, puis
--    active le kid : un kid actif a toujours sa KEK. Une panne entre les deux laisse un kid
--    réservé, jamais utilisé ni réattribué.
-- ---------------------------------------------------------------------------
CREATE TABLE kek_reservation (
  kid         INTEGER     PRIMARY KEY CHECK (kid BETWEEN 1 AND 65535),
  tenant_id   UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  replaces    INTEGER,                                     -- kid actif à remplacer ; absent : aucun kid actif
  reserved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, replaces) REFERENCES kek_key (tenant_id, kid)
);
COMMENT ON TABLE kek_reservation IS
  'Kid réservés par api avant la pose de leur KEK. Lue et écrite par kek_reserve() et kek_activate() seulement.';
REVOKE ALL ON kek_reservation FROM PUBLIC;
ALTER TABLE kek_reservation ENABLE ROW LEVEL SECURITY;
ALTER TABLE kek_reservation FORCE ROW LEVEL SECURITY;
CREATE POLICY kek_reservation_tenant ON kek_reservation USING (tenant_id = public.medimage_current_tenant())
  WITH CHECK (tenant_id = public.medimage_current_tenant());
CREATE TRIGGER kek_reservation_no_change BEFORE UPDATE OR DELETE ON kek_reservation
  FOR EACH ROW EXECUTE FUNCTION api_forbid_change();
CREATE TRIGGER kek_reservation_no_truncate BEFORE TRUNCATE ON kek_reservation
  FOR EACH STATEMENT EXECUTE FUNCTION api_forbid_change();

-- p_replaces : kid à remplacer, qui doit être le kid actif ; NULL : aucun kid ne doit être actif.
-- outcome : 'ok' ; 'non_declare' (établissement sans numéro d'émetteur) ; 'conflit' (p_replaces n'est pas le kid
-- actif) ; 'limite' (5 réservations en 24 h : un numéro de kid ne se réutilise pas, et il n'y en a que 65 535).
CREATE FUNCTION kek_reserve(p_replaces INTEGER, p_actor TEXT, p_corr TEXT)
RETURNS TABLE (outcome TEXT, reserved_kid INTEGER)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  v_kid    INTEGER;
BEGIN
  IF v_tenant IS NULL THEN
    RAISE EXCEPTION 'kek_reserve : tenant absent' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.tenant_issuer i WHERE i.tenant_id = v_tenant) THEN
    RETURN QUERY SELECT 'non_declare'::text, NULL::integer;
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('medimage.kek'), hashtext(v_tenant::text));
  IF p_replaces IS DISTINCT FROM (SELECT k.kid FROM public.kek_key k WHERE k.tenant_id = v_tenant AND k.status = 'active') THEN
    RETURN QUERY SELECT 'conflit'::text, NULL::integer;
    RETURN;
  END IF;
  IF (SELECT count(*) FROM public.kek_reservation r
       WHERE r.tenant_id = v_tenant AND r.reserved_at > now() - interval '24 hours') >= 5 THEN
    RETURN QUERY SELECT 'limite'::text, NULL::integer;
    RETURN;
  END IF;
  v_kid := nextval('public.kek_kid_seq')::integer;
  INSERT INTO public.kek_reservation (kid, tenant_id, replaces) VALUES (v_kid, v_tenant, p_replaces);
  PERFORM public.audit_append(v_tenant, 'KEY_REGISTRY_CHANGE', p_actor, 'kek_new:' || v_kid, 'SUCCESS', p_corr);
  RETURN QUERY SELECT 'ok'::text, v_kid;
END
$$;

-- Active un kid réservé par ce tenant depuis moins de 10 minutes : l'ancien kid est retiré et sa validité prend fin.
-- Rend faux si la situation a changé depuis la réservation.
CREATE FUNCTION kek_activate(p_kid INTEGER, p_signature BYTEA, p_anchor BYTEA, p_actor TEXT, p_corr TEXT) RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  -- W date une émission à la seconde entière : une clé plus précise refuserait celles de sa première seconde.
  v_from   TIMESTAMPTZ := date_trunc('second', now());
  r        public.kek_reservation%ROWTYPE;
BEGIN
  IF v_tenant IS NULL OR p_kid IS NULL OR p_signature IS NULL OR p_anchor IS NULL THEN
    RAISE EXCEPTION 'kek_activate : valeur absente' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('medimage.kek'), hashtext(v_tenant::text));
  SELECT * INTO r FROM public.kek_reservation k
   WHERE k.kid = p_kid AND k.tenant_id = v_tenant AND k.reserved_at > now() - interval '10 minutes';
  IF NOT FOUND
     OR EXISTS (SELECT 1 FROM public.kek_key k WHERE k.kid = p_kid AND k.tenant_id = v_tenant)
     OR r.replaces IS DISTINCT FROM (SELECT k.kid FROM public.kek_key k WHERE k.tenant_id = v_tenant AND k.status = 'active') THEN
    RETURN false;
  END IF;
  PERFORM public.audit_append(v_tenant, 'KEY_REGISTRY_CHANGE', p_actor, 'kek_active:' || p_kid, 'SUCCESS', p_corr);
  UPDATE public.kek_key k SET status = 'retired', retired_at = now() WHERE k.tenant_id = v_tenant AND k.kid = r.replaces;
  UPDATE public.signing_key k SET valid_to = greatest(now(), k.valid_from)
   WHERE k.tenant_id = v_tenant AND k.kid = r.replaces AND k.valid_to IS NULL AND k.revoked_at IS NULL;
  INSERT INTO public.kek_key (kid, tenant_id, status) VALUES (p_kid, v_tenant, 'active');
  INSERT INTO public.signing_key (kid, usage, tenant_id, public_key, valid_from)
    VALUES (p_kid, 'signature_w', v_tenant, p_signature, v_from), (p_kid, 'ancrage_journal', v_tenant, p_anchor, v_from);
  RETURN true;
END
$$;

-- ---------------------------------------------------------------------------
-- 3. Révocation. Les deux clés publiques d'un kid viennent de la même KEK : elles tombent ensemble.
--    Le kid actif est aussi retiré : plus d'import ni d'émission avant une nouvelle clé (échec
--    fermé). Date de la base (signing_key_check_update, V7), motif d'une liste fermée. Lecture
--    des anciens fichiers inchangée.
-- outcome : 'ok', 'absente', 'deja_revoquee'.
-- ---------------------------------------------------------------------------
CREATE FUNCTION signing_key_revoke(p_kid INTEGER, p_reason TEXT, p_actor TEXT, p_corr TEXT) RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_tenant UUID := public.medimage_current_tenant();
  v_all    BIGINT;
  v_open   BIGINT;
BEGIN
  IF v_tenant IS NULL OR p_kid IS NULL OR p_reason IS NULL THEN
    RAISE EXCEPTION 'signing_key_revoke : valeur absente' USING ERRCODE = '22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('medimage.kek'), hashtext(v_tenant::text));
  SELECT count(*), count(*) FILTER (WHERE k.revoked_at IS NULL) INTO v_all, v_open
    FROM public.signing_key k WHERE k.tenant_id = v_tenant AND k.kid = p_kid;
  IF v_all = 0 THEN
    RETURN 'absente';
  ELSIF v_open = 0 THEN
    RETURN 'deja_revoquee';
  END IF;
  PERFORM public.audit_append(v_tenant, 'KEY_REGISTRY_CHANGE', p_actor, 'key_revoked:' || p_kid || '.' || p_reason, 'SUCCESS', p_corr);
  UPDATE public.signing_key k SET revocation_reason = p_reason
   WHERE k.tenant_id = v_tenant AND k.kid = p_kid AND k.revoked_at IS NULL;
  UPDATE public.kek_key k SET status = 'retired', retired_at = now()
   WHERE k.tenant_id = v_tenant AND k.kid = p_kid AND k.status = 'active';
  RETURN 'ok';
END
$$;

-- ---------------------------------------------------------------------------
-- 4. Chaînes d'audit à ancrer et à vérifier : tous les tenants, celui de la plateforme compris. Des
--    identifiants seulement ; le contenu de chaque chaîne reste lu dans son tenant (RLS).
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_chain_tenants() RETURNS SETOF UUID
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT t.id FROM public.tenant t ORDER BY t.id
$$;

-- ---------------------------------------------------------------------------
-- 5. Journal d'audit : lecture par type et par corrélation ; types CHAIN_ANCHORED, CHAIN_VERIFIED
--    et ORIGINALS_CHECKED. La nouvelle liste contient l'ancienne : les entrées restent valides.
-- ---------------------------------------------------------------------------
CREATE INDEX audit_log_by_type ON audit_log (tenant_id, type, seq DESC);
CREATE INDEX audit_log_by_corr ON audit_log (tenant_id, corr, seq DESC);
ALTER TABLE audit_log DROP CONSTRAINT audit_log_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_type_check CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED','SERVICE_NOT_CONFIGURED','COPY_VIEWED','COPY_REFUSED',
               'EXCHANGE_CLOSED','CHAIN_ANCHORED','CHAIN_VERIFIED','ORIGINALS_CHECKED'));

-- ---------------------------------------------------------------------------
-- 6. Droits et propriété.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION tenant_policy_set(TEXT, BOOLEAN, TEXT, TEXT), kek_reserve(INTEGER, TEXT, TEXT),
  kek_activate(INTEGER, BYTEA, BYTEA, TEXT, TEXT), signing_key_revoke(INTEGER, TEXT, TEXT, TEXT), audit_chain_tenants() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_policy_set(TEXT, BOOLEAN, TEXT, TEXT), kek_reserve(INTEGER, TEXT, TEXT),
  kek_activate(INTEGER, BYTEA, BYTEA, TEXT, TEXT), signing_key_revoke(INTEGER, TEXT, TEXT, TEXT), audit_chain_tenants() TO api_app;
ALTER TABLE kek_reservation OWNER TO api_owner;
ALTER FUNCTION tenant_policy_set(TEXT, BOOLEAN, TEXT, TEXT)               OWNER TO api_owner;
ALTER FUNCTION kek_reserve(INTEGER, TEXT, TEXT)                           OWNER TO api_owner;
ALTER FUNCTION kek_activate(INTEGER, BYTEA, BYTEA, TEXT, TEXT)            OWNER TO api_owner;
ALTER FUNCTION signing_key_revoke(INTEGER, TEXT, TEXT, TEXT)              OWNER TO api_owner;
ALTER FUNCTION audit_chain_tenants()                                      OWNER TO platform_owner;
