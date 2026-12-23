-- =============================================================================
-- MedImage-Trust : données métier d'api, partie 4. Après V9__api_policy_deposit.sql.
-- PostgreSQL 18. Voir middleware/api/docs/schema.md.
--
--   1. image avec annotation incrustée : copie non marquée interdite par défaut ; permise
--      par une politique à part, avec un motif d'une liste fermée, et une alerte A4 ;
--   2. politique du destinataire « refuser les copies non marquées », vérifiée par le
--      dépôt ; un refus est écrit dans les deux chaînes d'audit ;
--   3. fermeture d'une relation d'échange : événement dans les deux chaînes ;
--   4. export de recherche : attestation, habilitation et jeton contrôlés par la base ;
--   5. registre des copies : lecture technique d'une copie, quel que soit son émetteur ;
--   6. résultats des vérifications et des analyses de fuite ;
--   7. types d'audit COPY_REFUSED et EXCHANGE_CLOSED.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regprocedure('public.deposit_reception(uuid,text,uuid,integer)') IS NULL THEN
    RAISE EXCEPTION 'V10__api_unmarked_copies_analysis : V9__api_policy_deposit.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Politiques. Tout est refusé par défaut à l'émission ; à la réception, une copie non
--    marquée est acceptée tant que l'établissement ne la refuse pas.
-- ---------------------------------------------------------------------------
ALTER TABLE tenant_policy
  ADD COLUMN burned_in_emission_allowed BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN reject_unmarked_copies     BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN tenant_policy.burned_in_emission_allowed IS
  'Copie non marquée permise pour une image à texte incrusté, en plus de degraded_emission_allowed, avec un motif.';
COMMENT ON COLUMN tenant_policy.reject_unmarked_copies IS
  'À la réception : toute copie non marquée est refusée par deposit_reception().';
GRANT INSERT (burned_in_emission_allowed, reject_unmarked_copies), UPDATE (burned_in_emission_allowed, reject_unmarked_copies)
  ON tenant_policy TO api_admin;
-- Le dépôt lit la politique du destinataire. api_owner est NOLOGIN : aucun compte de l'application n'a cette vue.
CREATE POLICY tenant_policy_deposit ON tenant_policy FOR SELECT TO api_owner USING (true);

ALTER TABLE emission
  ADD COLUMN unmarked_reason TEXT CHECK (unmarked_reason IN ('urgence', 'avis_diagnostique', 'continuite_soins')),
  ADD COLUMN burned_text_attested BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN emission.unmarked_reason IS
  'Motif d''une copie non marquée dont l''image porte un texte incrusté ; absent de toute autre copie.';
COMMENT ON COLUMN emission.burned_text_attested IS
  'Export de recherche : le demandeur atteste qu''aucun identifiant n''est incrusté dans les pixels (SEC-M05).';
ALTER TABLE emission ADD CONSTRAINT emission_unmarked_reason_degraded CHECK (degraded OR unmarked_reason IS NULL);
-- NOT VALID : toute nouvelle ligne est contrôlée ; les anciennes n'avaient pas cette colonne.
ALTER TABLE emission ADD CONSTRAINT emission_attested_check CHECK (burned_text_attested = (flow = 'recherche')) NOT VALID;
GRANT INSERT (unmarked_reason, burned_text_attested) ON emission TO api_app;

-- Même fonction que V8, plus : texte incrusté (annotation déclarée par le fichier ou signalée par une personne), et
-- contrôles de l'export de recherche. token_version = 0 : copie sans jeton de liaison.
CREATE OR REPLACE FUNCTION emission_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_token BOOLEAN;
  v_burned BOOLEAN;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.recipient r
                  WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.recipient_id AND r.active AND r.flow = NEW.flow) THEN
    RAISE EXCEPTION 'emission : destinataire refuse' USING ERRCODE = '23514';
  END IF;
  IF NEW.protocol_id IS NOT NULL THEN
    SELECT p.token_allowed INTO v_token FROM public.protocol p
     WHERE p.tenant_id = NEW.tenant_id AND p.id = NEW.protocol_id AND p.active AND p.laboratory_id = NEW.recipient_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'emission : protocole refuse' USING ERRCODE = '23514';
    END IF;
    IF NOT v_token AND NEW.token_version <> 0 THEN
      RAISE EXCEPTION 'emission : jeton non autorise par le protocole' USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.flow = 'recherche' AND NOT EXISTS (
       SELECT 1 FROM public.capability c
        WHERE c.tenant_id = NEW.tenant_id AND c.subject = NEW.requested_by AND c.capability = 'export_recherche' AND c.active) THEN
    RAISE EXCEPTION 'emission : habilitation absente' USING ERRCODE = '23514';
  END IF;
  IF NEW.degraded THEN
    IF NOT EXISTS (SELECT 1 FROM public.tenant_policy p
                    WHERE p.tenant_id = NEW.tenant_id AND p.degraded_emission_allowed) THEN
      RAISE EXCEPTION 'emission : mode degrade interdit par la politique' USING ERRCODE = '23514';
    END IF;
    v_burned := EXISTS (SELECT 1 FROM public.image i
                         WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.image_id
                           AND i.not_markable_reason = 'annotation_incrustee')
             OR EXISTS (SELECT 1 FROM public.roni_decision d
                         WHERE d.tenant_id = NEW.tenant_id AND d.image_id = NEW.image_id AND d.reason = 'texte_incruste');
    IF v_burned AND (NEW.unmarked_reason IS NULL OR NOT EXISTS (
         SELECT 1 FROM public.tenant_policy p WHERE p.tenant_id = NEW.tenant_id AND p.burned_in_emission_allowed)) THEN
      RAISE EXCEPTION 'emission : texte incruste, copie non marquee interdite' USING ERRCODE = '23514';
    END IF;
    IF NOT v_burned AND NEW.unmarked_reason IS NOT NULL THEN
      RAISE EXCEPTION 'emission : motif sans texte incruste' USING ERRCODE = '23514';
    END IF;
  ELSIF NOT EXISTS (SELECT 1 FROM public.image i
                     WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.image_id AND i.state = 'marquable') THEN
    RAISE EXCEPTION 'emission : image non marquable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------
-- 2. Dépôt. Même fonction que V9, plus : politique du destinataire (SQLState MT001, seul
--    refus distinct : l'émetteur doit savoir quoi changer), motif et alerte A4 d'une image
--    à texte incrusté, attestation d'un export de recherche dans le journal.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION deposit_reception(p_emission UUID, p_corr TEXT, p_file UUID, p_kid INTEGER) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  sender     UUID := public.medimage_current_tenant();
  e          RECORD;
  k          INTEGER;
  v_type     TEXT;
  v_resource TEXT;
BEGIN
  -- Lignes du tenant de session seulement : chaque lecture filtre sur sender ou sur le destinataire de l'annuaire.
  SELECT m.id, m.flow, m.degraded, m.file_id, m.copy_sha256, m.requested_by, m.unmarked_reason,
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
  IF e.degraded AND EXISTS (SELECT 1 FROM public.tenant_policy p
                             WHERE p.tenant_id = e.target AND p.reject_unmarked_copies) THEN
    RAISE EXCEPTION 'deposit_reception : copie non marquee refusee par le destinataire' USING ERRCODE = 'MT001';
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
  v_resource := 'EMISSION:' || e.id::text || CASE WHEN e.unmarked_reason IS NOT NULL THEN ':' || e.unmarked_reason
                                                  WHEN e.flow = 'recherche' THEN ':atteste' ELSE '' END;
  PERFORM public.audit_append(sender, v_type, e.requested_by::text, v_resource, 'SUCCESS', p_corr);
  IF e.degraded THEN
    -- Alertes dans la même transaction : une copie dégradée ne peut pas exister sans elles.
    PERFORM public.audit_append(sender, 'ALERT_RAISED', 'system', 'DEGRADED_EMISSION', 'SUCCESS', p_corr);
  END IF;
  IF e.unmarked_reason IS NOT NULL THEN
    PERFORM public.audit_append(sender, 'ALERT_RAISED', 'system', 'A4', 'SUCCESS', p_corr);
  END IF;
  -- Chez le destinataire : ni compte, ni motif, ni corrélation de l'émetteur, seulement l'identifiant de la copie.
  PERFORM public.audit_append(e.target, v_type, 'system', 'RECEPTION:' || e.id::text, 'SUCCESS', '-');
END
$$;

-- Le refus du dépôt annule toute sa transaction : cette fonction, appelée ensuite, l'écrit dans les deux chaînes et
-- clôt le traitement, ensemble. Elle revérifie tout, et un traitement n'est clos qu'une fois : un appel de trop, ou
-- sans refus réel, n'écrit rien chez l'autre établissement.
CREATE FUNCTION deposit_refused(p_job UUID, p_corr TEXT) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  sender UUID := public.medimage_current_tenant();
  j      RECORD;
  k      INTEGER;
BEGIN
  SELECT o.id, o.subject, r.recipient_tenant_id AS target
    INTO j
    FROM public.processing_job o
    JOIN public.recipient r ON r.tenant_id = o.tenant_id AND r.id = o.recipient_id AND r.active
    JOIN public.image i     ON i.tenant_id = o.tenant_id AND i.id = o.target_id AND i.state = 'non_marquable'
   WHERE o.id = p_job AND o.tenant_id = sender AND o.kind = 'emission' AND o.state = 'en_cours'
     FOR UPDATE OF o;
  IF NOT FOUND
     OR p_corr IS NULL OR p_corr !~ '^[A-Za-z0-9-]{1,64}$'
     OR NOT EXISTS (SELECT 1 FROM public.tenant_policy p WHERE p.tenant_id = j.target AND p.reject_unmarked_copies)
     OR NOT EXISTS (SELECT 1 FROM public.tenant_policy p WHERE p.tenant_id = sender AND p.degraded_emission_allowed)
     OR (sender <> j.target AND NOT EXISTS (
           SELECT 1 FROM public.tenant_exchange x
            WHERE x.tenant_id = sender AND x.recipient_tenant_id = j.target AND x.flow = 'clinique' AND x.active)) THEN
    RAISE EXCEPTION 'deposit_refused : aucun refus a enregistrer' USING ERRCODE = '42501';
  END IF;
  FOR k IN SELECT DISTINCT hashtext('medimage.audit_log:' || t::text) FROM unnest(ARRAY[sender, j.target]) t ORDER BY 1 LOOP
    PERFORM pg_advisory_xact_lock(k);
  END LOOP;
  PERFORM public.audit_append(sender, 'COPY_REFUSED', j.subject::text, 'EMISSION:' || j.id::text, 'DENIED', p_corr);
  PERFORM public.audit_append(j.target, 'COPY_REFUSED', 'system', 'RECEPTION:' || j.id::text, 'DENIED', '-');
  UPDATE public.processing_job SET state = 'echec', reason = 'refusee_par_destinataire', finished_at = clock_timestamp()
   WHERE tenant_id = sender AND id = j.id;
END
$$;
REVOKE ALL ON FUNCTION deposit_refused(UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION deposit_refused(UUID, TEXT) TO api_app;
ALTER FUNCTION deposit_refused(UUID, TEXT) OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 3. Fermeture d'une relation d'échange. Une copie déjà reçue reste lisible par son
--    destinataire : la fermeture arrête les dépôts, elle ne reprend rien. L'événement est
--    écrit par la base, chez les deux établissements, quel que soit l'outil utilisé.
-- ---------------------------------------------------------------------------
CREATE FUNCTION tenant_exchange_closed() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE k INTEGER;
BEGIN
  FOR k IN SELECT DISTINCT hashtext('medimage.audit_log:' || t::text)
             FROM unnest(ARRAY[OLD.tenant_id, OLD.recipient_tenant_id]) t ORDER BY 1 LOOP
    PERFORM pg_advisory_xact_lock(k);
  END LOOP;
  -- Ressource : l'autre établissement et le flux. Sens de la relation : « to » chez l'émetteur, « from » chez l'autre.
  PERFORM public.audit_append(OLD.tenant_id, 'EXCHANGE_CLOSED', 'system',
                              'to:' || OLD.recipient_tenant_id::text || ':' || OLD.flow, 'SUCCESS', '-');
  PERFORM public.audit_append(OLD.recipient_tenant_id, 'EXCHANGE_CLOSED', 'system',
                              'from:' || OLD.tenant_id::text || ':' || OLD.flow, 'SUCCESS', '-');
  RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION tenant_exchange_closed() FROM PUBLIC;
CREATE TRIGGER tenant_exchange_closed_update AFTER UPDATE ON tenant_exchange
  FOR EACH ROW WHEN (OLD.active AND NOT NEW.active) EXECUTE FUNCTION tenant_exchange_closed();
CREATE TRIGGER tenant_exchange_closed_delete AFTER DELETE ON tenant_exchange
  FOR EACH ROW WHEN (OLD.active) EXECUTE FUNCTION tenant_exchange_closed();
ALTER FUNCTION tenant_exchange_closed() OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 4. Registre des copies, pour vérifier une copie quel que soit son émetteur. Recherche
--    par le condensat exact de l'identifiant SOP de la copie, tiré au hasard à l'émission :
--    une ligne au plus, paramètres techniques seulement. Ni établissement, ni image, ni
--    destinataire, ni demandeur.
-- ---------------------------------------------------------------------------
CREATE UNIQUE INDEX emission_copy_uid ON emission (copy_uid_sha256);
CREATE POLICY emission_registry ON emission FOR SELECT TO api_owner USING (true);

CREATE FUNCTION emission_registry_lookup(p_uid_sha256 BYTEA)
RETURNS TABLE (id UUID, degraded BOOLEAN, issued_at TIMESTAMPTZ, signing_kid INTEGER, proof_sha256 BYTEA,
               profile_version SMALLINT, effective_bits SMALLINT, bits_stored SMALLINT, pixel_representation SMALLINT,
               signed_output BOOLEAN)
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT m.id, m.degraded, m.issued_at, m.signing_kid, m.proof_sha256, m.profile_version, m.effective_bits,
         m.bits_stored, m.pixel_representation, m.signed_output
    FROM public.emission m
   WHERE m.copy_uid_sha256 = p_uid_sha256
$$;
REVOKE ALL ON FUNCTION emission_registry_lookup(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION emission_registry_lookup(BYTEA) TO api_app;
ALTER FUNCTION emission_registry_lookup(BYTEA) OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 5. Résultats. Ajout seul ; lus avec leur traitement, donc par leur demandeur seulement.
--    Aucune donnée d'image : empreinte du fichier soumis, verdict et motif codé.
-- ---------------------------------------------------------------------------
CREATE TABLE verification_result (
  job_id      UUID    PRIMARY KEY,
  tenant_id   UUID    NOT NULL,
  file_sha256 BYTEA   NOT NULL CHECK (length(file_sha256) = 32),
  conformant  BOOLEAN NOT NULL,
  -- Absent : copie introuvable au registre, « non conforme » sans autre détail.
  reason      TEXT    CHECK (reason IN ('preuve_valide', 'preuve_absente', 'format_invalide', 'version_inconnue',
                                        'cle_inconnue', 'cle_expiree', 'cle_revoquee', 'signature_invalide',
                                        'masque_modifie', 'roi_modifiee', 'partition_s_modifiee',
                                        'profil_non_pris_en_charge')),
  FOREIGN KEY (tenant_id, job_id) REFERENCES processing_job (tenant_id, id),
  CHECK (conformant = (reason IS NOT DISTINCT FROM 'preuve_valide'))
);
COMMENT ON TABLE verification_result IS 'Verdict de la vérification d''une copie (CU06). Ajout seul.';

CREATE TABLE analysis_result (
  job_id      UUID             PRIMARY KEY,
  tenant_id   UUID             NOT NULL,
  file_sha256 BYTEA            NOT NULL CHECK (length(file_sha256) = 32),
  outcome     TEXT             NOT NULL CHECK (outcome IN ('attribue', 'incertain', 'impossible')),
  threshold   DOUBLE PRECISION CHECK (threshold > 0 AND threshold < 'Infinity'),
  UNIQUE (tenant_id, job_id),
  FOREIGN KEY (tenant_id, job_id) REFERENCES processing_job (tenant_id, id),
  CHECK (outcome = 'impossible' OR threshold IS NOT NULL)
);
COMMENT ON TABLE analysis_result IS 'Rapport d''analyse d''une copie suspecte (CU08). Ajout seul ; jamais une preuve.';

CREATE TABLE analysis_accusation (
  job_id       UUID             NOT NULL,
  tenant_id    UUID             NOT NULL,
  recipient_id UUID             NOT NULL,
  score        DOUBLE PRECISION NOT NULL CHECK (score > 0 AND score < 'Infinity'),
  confidence   TEXT             NOT NULL CHECK (confidence IN ('elevee', 'moyenne', 'faible')),
  PRIMARY KEY (job_id, recipient_id),
  FOREIGN KEY (tenant_id, job_id)       REFERENCES analysis_result (tenant_id, job_id),
  FOREIGN KEY (tenant_id, recipient_id) REFERENCES recipient (tenant_id, id)
);
COMMENT ON TABLE analysis_accusation IS 'Destinataires dont le score dépasse le seuil. Aucune ligne si rien n''est attribué (RM09).';

-- Aucun destinataire désigné sans franchissement du seuil : la base le refuse aussi.
CREATE FUNCTION analysis_accusation_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.analysis_result a
                  WHERE a.tenant_id = NEW.tenant_id AND a.job_id = NEW.job_id AND a.outcome = 'attribue'
                    AND NEW.score > a.threshold) THEN
    RAISE EXCEPTION 'analysis_accusation : seuil non franchi' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER analysis_accusation_insert_guard BEFORE INSERT ON analysis_accusation
  FOR EACH ROW EXECUTE FUNCTION analysis_accusation_check_insert();
ALTER FUNCTION analysis_accusation_check_insert() OWNER TO api_owner;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['verification_result', 'analysis_result', 'analysis_accusation'] LOOP
    EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON public.%I USING (tenant_id = public.medimage_current_tenant()) '
                   'WITH CHECK (tenant_id = public.medimage_current_tenant())', t || '_tenant', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON public.%I '
                   'FOR EACH ROW EXECUTE FUNCTION public.api_forbid_change()', t || '_no_change', t);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON public.%I '
                   'FOR EACH STATEMENT EXECUTE FUNCTION public.api_forbid_change()', t || '_no_truncate', t);
    EXECUTE format('GRANT SELECT, INSERT ON public.%I TO api_app', t);
    EXECUTE format('ALTER TABLE public.%I OWNER TO api_owner', t);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 6. Journal d'audit : deux types de plus dans la liste fermée. La nouvelle liste contient
--    l'ancienne : toutes les entrées existantes restent valides.
-- ---------------------------------------------------------------------------
ALTER TABLE audit_log DROP CONSTRAINT audit_log_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_type_check CHECK (type IN (
               'AUTH_SUCCESS','AUTH_FAILURE','LOGOUT','ACCESS_DENIED','FILE_IMPORTED','FILE_REJECTED',
               'ROI_VALIDATED','ROI_REFUSED','COPY_ISSUED','COPY_ISSUED_DEGRADED','COPY_DOWNLOADED',
               'EXTRACTION_PERFORMED','EXTRACTION_DENIED','VERIFICATION_PERFORMED','COPY_ANALYZED',
               'RESEARCH_EXPORT','RESEARCH_EXPORT_REFUSED','ROLE_CHANGE','KEY_REGISTRY_CHANGE','KEY_ROTATION',
               'ORIGINAL_HASH_MISMATCH','ALERT_RAISED','SERVICE_NOT_CONFIGURED','COPY_VIEWED','COPY_REFUSED',
               'EXCHANGE_CLOSED'));
