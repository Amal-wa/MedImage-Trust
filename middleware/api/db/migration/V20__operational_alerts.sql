-- =============================================================================
-- MedImage-Trust : changements du registre des clés notifiés, alertes d'exploitation.
-- Après V19__emission_degradee_permise.sql. PostgreSQL 18.
-- Exigences SEC-K05 et SEC-R04. Voir middleware/api/docs/audit.md.
--
--   1. kek_activate() et signing_key_revoke() : mêmes règles qu'en V14, plus l'alerte A5 du responsable sécurité ;
--   2. trois règles d'alerte d'exploitation, écrites dans la chaîne de la plateforme ;
--   3. un type d'audit de plus : essai de restauration ;
--   4. server_error_minute : réponses 5xx par application et par minute ;
--   5. processing_jobs_waiting() : traitements en cours depuis trop longtemps, tous établissements confondus.
--
-- Rien n'est compté dans l'application : un redémarrage n'efface rien, toutes les instances comptent ensemble.
--
-- Aucun seuil ici : ils viennent de common.audit.AlertPolicy (core).
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.tenant_issuer_default_policy()') IS NULL THEN
    RAISE EXCEPTION 'V20__operational_alerts : V19__emission_degradee_permise.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Registre des clés (SEC-K05). L'alerte est écrite avec le changement : aucune panne ne peut les séparer. Propriétaire
--    et droits inchangés (CREATE OR REPLACE).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION kek_activate(p_kid INTEGER, p_signature BYTEA, p_anchor BYTEA, p_actor TEXT, p_corr TEXT) RETURNS BOOLEAN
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
  PERFORM public.audit_append(v_tenant, 'ALERT_RAISED', 'system', 'A5:kek_active.' || p_kid, 'SUCCESS', p_corr);
  UPDATE public.kek_key k SET status = 'retired', retired_at = now() WHERE k.tenant_id = v_tenant AND k.kid = r.replaces;
  UPDATE public.signing_key k SET valid_to = greatest(now(), k.valid_from)
   WHERE k.tenant_id = v_tenant AND k.kid = r.replaces AND k.valid_to IS NULL AND k.revoked_at IS NULL;
  INSERT INTO public.kek_key (kid, tenant_id, status) VALUES (p_kid, v_tenant, 'active');
  INSERT INTO public.signing_key (kid, usage, tenant_id, public_key, valid_from)
    VALUES (p_kid, 'signature_w', v_tenant, p_signature, v_from), (p_kid, 'ancrage_journal', v_tenant, p_anchor, v_from);
  RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION signing_key_revoke(p_kid INTEGER, p_reason TEXT, p_actor TEXT, p_corr TEXT) RETURNS TEXT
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
  PERFORM public.audit_append(v_tenant, 'ALERT_RAISED', 'system', 'A5:key_revoked.' || p_kid, 'SUCCESS', p_corr);
  UPDATE public.signing_key k SET revocation_reason = p_reason
   WHERE k.tenant_id = v_tenant AND k.kid = p_kid AND k.revoked_at IS NULL;
  UPDATE public.kek_key k SET status = 'retired', retired_at = now()
   WHERE k.tenant_id = v_tenant AND k.kid = p_kid AND k.status = 'active';
  RETURN 'ok';
END
$$;

-- ---------------------------------------------------------------------------
-- 2. Alertes d'exploitation (SEC-R04). La nouvelle liste contient l'ancienne.
-- ---------------------------------------------------------------------------
ALTER TABLE security_alert DROP CONSTRAINT security_alert_rule_check;
ALTER TABLE security_alert ADD CONSTRAINT security_alert_rule_check CHECK (rule IN (
               'A1', 'A1B', 'A2', 'A3', 'A4', 'A5', 'ORIGIN_FAILURES', 'SUCCESS_AFTER_FAILURES', 'LIMIT_EXCEEDED',
               'EMISSION_LIMITED', 'REJECTIONS_SURGE', 'SERVER_ERRORS', 'QUEUE_SATURATED'));

-- ---------------------------------------------------------------------------
-- 3. Type RESTORE_TESTED, écrit par api-admin.sh restore-tested. La nouvelle liste contient l'ancienne.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_log DROP CONSTRAINT audit_log_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_type_check CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED','SERVICE_NOT_CONFIGURED','COPY_VIEWED','COPY_REFUSED',
               'EXCHANGE_CLOSED','CHAIN_ANCHORED','CHAIN_VERIFIED','ORIGINALS_CHECKED','ORPHAN_FILE','ORPHANS_CHECKED',
               'REFUSALS_SUMMARY','RESTORE_TESTED'));

-- ---------------------------------------------------------------------------
-- 4. Réponses 5xx (SEC-R04). Table de la plateforme, sans tenant : ni adresse, ni compte, ni chemin. Deux fonctions sont la
--    seule voie. Une ligne par minute où une erreur a eu lieu ; les plus anciennes sont retirées par l'erreur suivante.
-- ---------------------------------------------------------------------------
CREATE TABLE server_error_minute (
  application TEXT        NOT NULL CHECK (application IN ('api', 'iam')),
  minute      TIMESTAMPTZ NOT NULL,
  errors      INTEGER     NOT NULL CHECK (errors > 0),
  PRIMARY KEY (application, minute)
);
COMMENT ON TABLE server_error_minute IS 'Réponses 5xx par application et par minute, toutes instances confondues.';
REVOKE ALL ON server_error_minute FROM PUBLIC;
ALTER TABLE server_error_minute ENABLE ROW LEVEL SECURITY;
ALTER TABLE server_error_minute FORCE ROW LEVEL SECURITY;
CREATE POLICY server_error_minute_functions ON server_error_minute TO api_owner USING (true) WITH CHECK (true);

CREATE FUNCTION server_error_add(p_application TEXT, p_keep INTERVAL, p_now TIMESTAMPTZ) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF p_application IS NULL OR p_keep IS NULL OR p_now IS NULL THEN
    RAISE EXCEPTION 'server_error_add : valeur absente' USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.server_error_minute AS m (application, minute, errors) VALUES (p_application, date_trunc('minute', p_now), 1)
    ON CONFLICT (application, minute) DO UPDATE SET errors = least(m.errors, 1000000) + 1;
  DELETE FROM public.server_error_minute m WHERE m.application = p_application AND m.minute < p_now - p_keep;
END
$$;

-- Minute entamée au début de la fenêtre comprise : le décompte porte sur p_window et moins d'une minute de plus, jamais sur moins.
CREATE FUNCTION server_error_count(p_application TEXT, p_window INTERVAL, p_now TIMESTAMPTZ) RETURNS INTEGER
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT coalesce(sum(m.errors), 0)::integer FROM public.server_error_minute m
   WHERE m.application = p_application AND m.minute >= date_trunc('minute', p_now - p_window)
$$;

-- ---------------------------------------------------------------------------
-- 5. File de traitement (SEC-R04). L'appelant n'apprend qu'un nombre. platform_owner, sans connexion, ne lit que trois colonnes :
--    les fonctions d'api_owner gardent leur vue limitée au tenant. Un traitement hors délai n'est plus en cours.
-- ---------------------------------------------------------------------------
GRANT SELECT (state, created_at, deadline_at) ON processing_job TO platform_owner;
CREATE POLICY processing_job_waiting ON processing_job FOR SELECT TO platform_owner USING (true);
CREATE INDEX processing_job_running ON processing_job (created_at) WHERE state = 'en_cours';

CREATE FUNCTION processing_jobs_waiting(p_age INTERVAL, p_now TIMESTAMPTZ) RETURNS INTEGER
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT count(*)::integer FROM public.processing_job j
   WHERE j.state = 'en_cours' AND j.created_at < p_now - p_age AND j.deadline_at > p_now
$$;

-- ---------------------------------------------------------------------------
-- 6. Droits et propriété.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION
  server_error_add(TEXT, INTERVAL, TIMESTAMPTZ),
  server_error_count(TEXT, INTERVAL, TIMESTAMPTZ),
  processing_jobs_waiting(INTERVAL, TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION server_error_add(TEXT, INTERVAL, TIMESTAMPTZ), server_error_count(TEXT, INTERVAL, TIMESTAMPTZ)
  TO api_app, iam_app;
GRANT EXECUTE ON FUNCTION processing_jobs_waiting(INTERVAL, TIMESTAMPTZ) TO api_app;
ALTER TABLE server_error_minute OWNER TO api_owner;
ALTER FUNCTION server_error_add(TEXT, INTERVAL, TIMESTAMPTZ)   OWNER TO api_owner;
ALTER FUNCTION server_error_count(TEXT, INTERVAL, TIMESTAMPTZ) OWNER TO api_owner;
ALTER FUNCTION processing_jobs_waiting(INTERVAL, TIMESTAMPTZ)  OWNER TO platform_owner;
