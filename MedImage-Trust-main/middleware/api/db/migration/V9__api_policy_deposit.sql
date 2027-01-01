-- =============================================================================
-- MedImage-Trust : données métier d'api, partie 3. Après V8__api_emission_exchange.sql.
-- PostgreSQL 18. Voir middleware/api/docs/schema.md.
--
--   1. politique « validation de la RONI par une deuxième personne » ;
--   2. dépôt : la copie du destinataire est un second fichier, chiffré avec la KEK de
--      SON établissement ; deposit_reception() reçoit ce fichier et ce kid et refuse tout
--      kid qui n'est pas la KEK active du destinataire ;
--   3. émission dégradée : alerte écrite dans la même transaction que le dépôt ;
--   4. 64 destinataires au plus par image (code de Tardos, dossier v2.6 SEC-D05) ;
--   5. destinataire gardé avec le suivi d'une émission ;
--   6. types d'audit SERVICE_NOT_CONFIGURED (établissement sans KEK utilisable) et
--      COPY_VIEWED (aperçu d'une copie reçue).
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.reception') IS NULL THEN
    RAISE EXCEPTION 'V9__api_policy_deposit : V8__api_emission_exchange.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Deuxième personne. Désactivée par défaut. Le contrôle est dans la base : aucun
--    appelant ne peut l'oublier. Un refus de la RONI reste permis à la personne qui a
--    importé : il ne rend rien marquable.
-- ---------------------------------------------------------------------------
ALTER TABLE tenant_policy ADD COLUMN second_person_required BOOLEAN NOT NULL DEFAULT false;
COMMENT ON TABLE tenant_policy IS
  'Politique de l''établissement. Aucune ligne : émission dégradée interdite, deuxième personne non exigée.';
COMMENT ON COLUMN tenant_policy.second_person_required IS
  'La RONI doit être validée par une autre personne que celle qui a importé l''image.';
GRANT INSERT (second_person_required), UPDATE (second_person_required) ON tenant_policy TO api_admin;

CREATE FUNCTION roni_decision_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NEW.decision = 'valider'
     AND EXISTS (SELECT 1 FROM public.tenant_policy p WHERE p.tenant_id = NEW.tenant_id AND p.second_person_required)
     AND NOT EXISTS (SELECT 1 FROM public.image i
                      WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.image_id AND i.imported_by <> NEW.decided_by) THEN
    RAISE EXCEPTION 'roni_decision : deuxieme personne exigee' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER roni_decision_insert_guard BEFORE INSERT ON roni_decision
  FOR EACH ROW EXECUTE FUNCTION roni_decision_check_insert();
ALTER FUNCTION roni_decision_check_insert() OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 2. Destinataires joignables et KEK de dépôt. Rend, pour l'annuaire du tenant de
--    session seulement, les destinataires vers lesquels un dépôt est permis, avec le
--    numéro (kid) de la KEK active de leur établissement, ou NULL s'il n'en a pas. Un
--    kid n'est pas un secret : W le porte. Aucun autre renseignement de l'autre tenant.
-- ---------------------------------------------------------------------------
CREATE POLICY kek_key_deposit ON kek_key FOR SELECT TO api_owner USING (true);

CREATE FUNCTION deposit_targets(p_flow TEXT)
RETURNS TABLE (recipient_id UUID, kid INTEGER)
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT r.id, k.kid
    FROM public.recipient r
    JOIN public.tenant s ON s.id = r.tenant_id AND s.status = 'active'
    JOIN public.tenant t ON t.id = r.recipient_tenant_id AND t.status = 'active'
    LEFT JOIN public.kek_key k ON k.tenant_id = r.recipient_tenant_id AND k.status = 'active'
   WHERE r.tenant_id = public.medimage_current_tenant() AND r.active AND r.flow = p_flow
     AND (r.recipient_tenant_id = r.tenant_id
          OR EXISTS (SELECT 1 FROM public.tenant_exchange x
                      WHERE x.tenant_id = r.tenant_id AND x.recipient_tenant_id = r.recipient_tenant_id
                        AND x.flow = r.flow AND x.active))
$$;
REVOKE ALL ON FUNCTION deposit_targets(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deposit_targets(TEXT) TO api_app;
ALTER FUNCTION deposit_targets(TEXT) OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 3. Dépôt avec le fichier du destinataire. L'ancienne fonction déposait le fichier de
--    l'émetteur, illisible par le destinataire : retirée (jamais appelée en production).
-- ---------------------------------------------------------------------------
DROP FUNCTION deposit_reception(UUID, TEXT);

-- NOT VALID : contrôle toute nouvelle ligne sans relire les anciennes (aucune en production).
ALTER TABLE reception ADD CONSTRAINT reception_kek_fk
  FOREIGN KEY (tenant_id, kek_kid) REFERENCES kek_key (tenant_id, kid) NOT VALID;
COMMENT ON COLUMN reception.file_id IS 'Fichier propre au destinataire, distinct de celui de l''émetteur.';
COMMENT ON COLUMN reception.kek_kid IS 'KEK de l''établissement destinataire.';
COMMENT ON COLUMN emission.file_id IS 'Exemplaire gardé par l''émetteur, chiffré avec sa KEK.';

CREATE FUNCTION deposit_reception(p_emission UUID, p_corr TEXT, p_file UUID, p_kid INTEGER) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  sender   UUID := public.medimage_current_tenant();
  e        RECORD;
  k        INTEGER;
  v_type   TEXT;
BEGIN
  -- Lignes du tenant de session seulement (FORCE ROW LEVEL SECURITY s'applique à api_owner), sauf kek_key.
  SELECT m.id, m.flow, m.degraded, m.file_id, m.copy_sha256, m.requested_by,
         r.recipient_tenant_id AS target, r.recipient_subject AS subject, i.modality, s.label
    INTO e
    FROM public.emission m
    JOIN public.recipient r     ON r.tenant_id = m.tenant_id AND r.id = m.recipient_id AND r.active
    JOIN public.image i         ON i.tenant_id = m.tenant_id AND i.id = m.image_id
    JOIN public.tenant_issuer s ON s.tenant_id = m.tenant_id
   WHERE m.id = p_emission AND m.tenant_id = sender;
  IF NOT FOUND
     OR p_corr IS NULL OR p_corr !~ '^[A-Za-z0-9-]{1,64}$'
     OR p_file IS NULL OR p_file = e.file_id
     OR (SELECT count(*) FROM public.tenant t WHERE t.id IN (sender, e.target) AND t.status = 'active')
        <> (CASE WHEN sender = e.target THEN 1 ELSE 2 END)
     OR (sender <> e.target AND NOT EXISTS (
           SELECT 1 FROM public.tenant_exchange x
            WHERE x.tenant_id = sender AND x.recipient_tenant_id = e.target AND x.flow = e.flow AND x.active))
     OR NOT EXISTS (SELECT 1 FROM public.kek_key a
                     WHERE a.tenant_id = e.target AND a.kid = p_kid AND a.status = 'active') THEN
    RAISE EXCEPTION 'deposit_reception : depot refuse' USING ERRCODE = '42501';
  END IF;

  -- Verrous des deux chaînes d'audit, toujours dans le même ordre : deux dépôts croisés (A vers B, B vers A) ne se
  -- bloquent pas. L'appelant n'écrit aucun événement d'audit dans la même transaction avant cet appel.
  FOR k IN SELECT DISTINCT hashtext('medimage.audit_log:' || t::text) FROM unnest(ARRAY[sender, e.target]) t ORDER BY 1 LOOP
    PERFORM pg_advisory_xact_lock(k);
  END LOOP;

  PERFORM set_config('medimage.tenant_id', e.target::text, true);
  INSERT INTO public.reception (emission_id, tenant_id, recipient_subject, sender_label, flow, modality, degraded,
                                file_id, kek_kid, copy_sha256)
  VALUES (e.id, e.target, e.subject, e.label, e.flow, e.modality, e.degraded, p_file, p_kid, e.copy_sha256);
  PERFORM set_config('medimage.tenant_id', sender::text, true);

  v_type := CASE WHEN e.degraded THEN 'COPY_ISSUED_DEGRADED' WHEN e.flow = 'recherche' THEN 'RESEARCH_EXPORT'
                 ELSE 'COPY_ISSUED' END;
  PERFORM public.audit_append(sender, v_type, e.requested_by::text, 'EMISSION:' || e.id::text, 'SUCCESS', p_corr);
  IF e.degraded THEN
    -- Alerte dans la même transaction : une copie dégradée ne peut pas exister sans elle.
    PERFORM public.audit_append(sender, 'ALERT_RAISED', 'system', 'DEGRADED_EMISSION', 'SUCCESS', p_corr);
  END IF;
  -- Chez le destinataire : ni compte ni corrélation de l'émetteur, seulement l'identifiant de la copie.
  PERFORM public.audit_append(e.target, v_type, 'system', 'RECEPTION:' || e.id::text, 'SUCCESS', '-');
END
$$;
REVOKE ALL ON FUNCTION deposit_reception(UUID, TEXT, UUID, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deposit_reception(UUID, TEXT, UUID, INTEGER) TO api_app;
ALTER FUNCTION deposit_reception(UUID, TEXT, UUID, INTEGER) OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 4. 64 destinataires au plus par image : au-delà, l'attribution d'une fuite n'est plus
--    garantie. Verrou par image : deux émissions en même temps ne dépassent pas la limite.
-- ---------------------------------------------------------------------------
CREATE FUNCTION emission_check_recipients() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT NEW.degraded THEN
    PERFORM pg_advisory_xact_lock(9, hashtext(NEW.image_id::text));   -- clé double : distincte des verrous d'audit
    IF (SELECT count(DISTINCT m.recipient_id) FROM public.emission m
         WHERE m.tenant_id = NEW.tenant_id AND m.image_id = NEW.image_id AND NOT m.degraded
           AND m.recipient_id <> NEW.recipient_id) >= 64 THEN
      RAISE EXCEPTION 'emission : trop de destinataires pour cette image' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER emission_recipients_guard BEFORE INSERT ON emission
  FOR EACH ROW EXECUTE FUNCTION emission_check_recipients();
ALTER FUNCTION emission_check_recipients() OWNER TO api_owner;
CREATE INDEX emission_image ON emission (tenant_id, image_id, recipient_id);

-- ---------------------------------------------------------------------------
-- 5. Suivi d'une émission : l'identifiant du traitement est celui de l'émission.
-- ---------------------------------------------------------------------------
ALTER TABLE processing_job ADD COLUMN recipient_id UUID;
ALTER TABLE processing_job ADD CONSTRAINT processing_job_recipient_fk
  FOREIGN KEY (tenant_id, recipient_id) REFERENCES recipient (tenant_id, id);
ALTER TABLE processing_job ADD CONSTRAINT processing_job_recipient_check
  CHECK ((kind IN ('emission', 'export_recherche')) = (recipient_id IS NOT NULL)) NOT VALID;
GRANT INSERT (recipient_id) ON processing_job TO api_app;

-- ---------------------------------------------------------------------------
-- 6. Journal d'audit : deux types de plus dans la liste fermée. La
--    nouvelle liste contient l'ancienne : toutes les entrées existantes restent valides.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_log DROP CONSTRAINT audit_log_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_type_check CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED','SERVICE_NOT_CONFIGURED','COPY_VIEWED'));
