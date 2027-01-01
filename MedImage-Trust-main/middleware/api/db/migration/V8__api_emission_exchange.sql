-- =============================================================================
-- MedImage-Trust : données métier d'api, partie 2 (copies émises, relations
-- d'échange entre établissements, réception). Après V7__api_core.sql. PostgreSQL 18.
-- Voir middleware/api/docs/schema.md (« Dépôt chez un autre établissement »).
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
--
-- Une émission peut viser un compte d'un autre établissement. La sécurité au niveau des
-- lignes interdit à l'émetteur d'écrire chez lui : seule deposit_reception() le fait.
--   - elle appartient à api_owner (SECURITY DEFINER, search_path fixé) ;
--   - elle ne reçoit que l'identifiant de l'émission : le destinataire vient de la base,
--     jamais de l'appelant ;
--   - elle exige : émission du tenant de session, destinataire actif, tenant
--     destinataire actif, relation d'échange active pour ce flux ;
--   - elle n'insère que la ligne de réception et un événement dans la chaîne d'audit de
--     chacun des deux tenants ; elle ne rend rien (void), et tout refus a le même
--     message et le même SQLState : rien de l'autre tenant ne peut être lu par elle.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.recipient') IS NULL THEN
    RAISE EXCEPTION 'V8__api_emission_exchange : V7__api_core.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Relations d'échange autorisées, orientées (émetteur vers destinataire), par flux.
--    Gérées par l'outil en ligne de commande, dans le tenant émetteur.
-- ---------------------------------------------------------------------------
CREATE TABLE tenant_exchange (
  tenant_id           UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),   -- émetteur
  recipient_tenant_id UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  flow                TEXT        NOT NULL CHECK (flow IN ('clinique', 'recherche')),
  active              BOOLEAN     NOT NULL DEFAULT true,
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, recipient_tenant_id, flow),
  CHECK (tenant_id <> recipient_tenant_id)
);
COMMENT ON TABLE tenant_exchange IS
  'Relations d''échange autorisées entre établissements. Aucune ligne : aucun dépôt (échec fermé).';

-- ---------------------------------------------------------------------------
-- 2. Copies émises. Ajout seul. Une copie marquée porte tous ses paramètres ; une
--    copie dégradée n'en porte aucun et le dit (status).
-- ---------------------------------------------------------------------------
CREATE TABLE emission (
  id                   UUID        PRIMARY KEY,
  tenant_id            UUID        NOT NULL,
  image_id             UUID        NOT NULL,
  recipient_id         UUID        NOT NULL,
  protocol_id          UUID,
  flow                 TEXT        NOT NULL CHECK (flow IN ('clinique', 'recherche')),
  degraded             BOOLEAN     NOT NULL,
  status               TEXT        NOT NULL GENERATED ALWAYS AS
                         (CASE WHEN degraded THEN 'emise_degradee' ELSE 'emise' END) STORED,
  requested_by         UUID        NOT NULL,
  issued_at            TIMESTAMPTZ NOT NULL DEFAULT now(),   -- date du serveur, non accordée à l'insertion
  file_id              UUID        NOT NULL UNIQUE,
  kek_kid              INTEGER     NOT NULL,
  copy_sha256          BYTEA       NOT NULL CHECK (length(copy_sha256) = 32),
  copy_uid_sha256      BYTEA       NOT NULL CHECK (length(copy_uid_sha256) = 32),   -- condensat du SOP UID de la copie
  signing_kid          INTEGER,
  proof_sha256         BYTEA       UNIQUE CHECK (length(proof_sha256) = 32),        -- condensat des 208 octets de W
  f_commit             BYTEA       CHECK (length(f_commit) = 16),
  token_version        SMALLINT    CHECK (token_version BETWEEN 0 AND 255),
  profile_version      SMALLINT    CHECK (profile_version >= 1),
  effective_bits       SMALLINT    CHECK (effective_bits BETWEEN 8 AND 16),
  qim_delta            INTEGER     CHECK (qim_delta BETWEEN 1 AND 65535),
  bits_stored          SMALLINT    CHECK (bits_stored BETWEEN 8 AND 16),
  pixel_representation SMALLINT    CHECK (pixel_representation IN (0, 1)),
  signed_output        BOOLEAN,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, image_id)     REFERENCES image (tenant_id, id),
  FOREIGN KEY (tenant_id, recipient_id) REFERENCES recipient (tenant_id, id),
  FOREIGN KEY (tenant_id, protocol_id)  REFERENCES protocol (tenant_id, id),
  FOREIGN KEY (tenant_id, kek_kid)      REFERENCES kek_key (tenant_id, kid),
  FOREIGN KEY (tenant_id, signing_kid)  REFERENCES kek_key (tenant_id, kid),
  CHECK ((flow = 'recherche') = (protocol_id IS NOT NULL)),
  CHECK (NOT degraded OR flow = 'clinique'),
  CHECK (num_nonnulls(signing_kid, proof_sha256, f_commit, token_version, profile_version, effective_bits, qim_delta,
                      bits_stored, pixel_representation, signed_output) = CASE WHEN degraded THEN 0 ELSE 10 END)
);
CREATE INDEX emission_recent ON emission (tenant_id, issued_at DESC, id);
COMMENT ON TABLE emission IS
  'Registre des copies émises, en ajout seul : destinataire, empreinte, paramètres techniques, statut (émise ou émise en mode dégradé).';

-- Contrôles que l'application ne peut pas contourner : image marquable pour une copie marquée, politique de
-- l'établissement pour une copie dégradée, flux et destinataire cohérents, protocole actif du laboratoire visé.
CREATE FUNCTION emission_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.recipient r
                  WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.recipient_id AND r.active AND r.flow = NEW.flow) THEN
    RAISE EXCEPTION 'emission : destinataire refuse' USING ERRCODE = '23514';
  END IF;
  IF NEW.protocol_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM public.protocol p
        WHERE p.tenant_id = NEW.tenant_id AND p.id = NEW.protocol_id AND p.active
          AND p.laboratory_id = NEW.recipient_id) THEN
    RAISE EXCEPTION 'emission : protocole refuse' USING ERRCODE = '23514';
  END IF;
  IF NEW.degraded THEN
    IF NOT EXISTS (SELECT 1 FROM public.tenant_policy p
                    WHERE p.tenant_id = NEW.tenant_id AND p.degraded_emission_allowed) THEN
      RAISE EXCEPTION 'emission : mode degrade interdit par la politique' USING ERRCODE = '23514';
    END IF;
  ELSIF NOT EXISTS (SELECT 1 FROM public.image i
                     WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.image_id AND i.state = 'marquable') THEN
    RAISE EXCEPTION 'emission : image non marquable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER emission_insert_guard BEFORE INSERT ON emission
  FOR EACH ROW EXECUTE FUNCTION emission_check_insert();
CREATE TRIGGER emission_no_change BEFORE UPDATE OR DELETE ON emission
  FOR EACH ROW EXECUTE FUNCTION api_forbid_change();
CREATE TRIGGER emission_no_truncate BEFORE TRUNCATE ON emission
  FOR EACH STATEMENT EXECUTE FUNCTION api_forbid_change();

-- ---------------------------------------------------------------------------
-- 3. Copies reçues : ligne du tenant DESTINATAIRE, écrite par deposit_reception()
--    seulement. Aucun identifiant de compte ni de tenant de l'émetteur.
-- ---------------------------------------------------------------------------
CREATE TABLE reception (
  emission_id       UUID        PRIMARY KEY,
  tenant_id         UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  recipient_subject UUID        NOT NULL,                    -- compte destinataire, seul lecteur
  sender_label      TEXT        NOT NULL,                    -- nom de l'établissement émetteur
  flow              TEXT        NOT NULL CHECK (flow IN ('clinique', 'recherche')),
  modality          TEXT        NOT NULL,
  degraded          BOOLEAN     NOT NULL,
  file_id           UUID        NOT NULL UNIQUE,
  kek_kid           INTEGER     NOT NULL CHECK (kek_kid BETWEEN 1 AND 65535),       -- KEK de l'émetteur
  copy_sha256       BYTEA       NOT NULL CHECK (length(copy_sha256) = 32),
  received_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX reception_recent ON reception (tenant_id, recipient_subject, received_at DESC, emission_id);
COMMENT ON TABLE reception IS 'Copies reçues par un établissement. Ajout seul, par deposit_reception() seulement.';
CREATE TRIGGER reception_no_change BEFORE UPDATE OR DELETE ON reception
  FOR EACH ROW EXECUTE FUNCTION api_forbid_change();
CREATE TRIGGER reception_no_truncate BEFORE TRUNCATE ON reception
  FOR EACH STATEMENT EXECUTE FUNCTION api_forbid_change();

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_exchange', 'emission', 'reception'] LOOP
    EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON public.%I USING (tenant_id = public.medimage_current_tenant()) '
                   'WITH CHECK (tenant_id = public.medimage_current_tenant())', t || '_tenant', t);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 4. Ajout d'une entrée d'audit depuis une fonction SQL (deposit_reception) : même
--    forme canonique que AuditChainFormat ; le déclencheur de audit_log recalcule le
--    hash et refuse tout écart. Réservée à api_owner : jamais accordée à un compte.
-- ---------------------------------------------------------------------------
CREATE FUNCTION audit_append(p_tenant UUID, p_type TEXT, p_actor TEXT, p_resource TEXT, p_result TEXT, p_corr TEXT)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  previous TEXT   := current_setting('medimage.tenant_id', true);
  v_ts     BIGINT := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
  v_seq    BIGINT;
  v_prev   BYTEA;
BEGIN
  IF p_tenant IS NULL OR p_type IS NULL OR p_actor IS NULL OR p_resource IS NULL OR p_result IS NULL OR p_corr IS NULL THEN
    RAISE EXCEPTION 'audit_append : valeur absente' USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('medimage.tenant_id', p_tenant::text, true);
  -- Même verrou que le déclencheur et que les écrivains Java : la tête lue reste la tête.
  PERFORM pg_advisory_xact_lock(hashtext('medimage.audit_log:' || p_tenant::text));
  SELECT a.seq, a.entry_hash INTO v_seq, v_prev
    FROM public.audit_log a WHERE a.tenant_id = p_tenant ORDER BY a.seq DESC LIMIT 1;
  v_seq  := coalesce(v_seq, 0) + 1;
  v_prev := coalesce(v_prev, public.audit_genesis(p_tenant));
  INSERT INTO public.audit_log (tenant_id, seq, ts_ms, type, actor, resource, result, corr, digest, prev_hash, entry_hash)
  VALUES (p_tenant, v_seq, v_ts, p_type, p_actor, p_resource, p_result, p_corr, '', v_prev,
          sha256(convert_to('MIT-LOG-v1', 'UTF8') || '\x00'::bytea || v_prev || convert_to(
            '{"actor":"' || p_actor || '","corr":"' || p_corr || '","digest":"","resource":"' || p_resource
            || '","result":"' || p_result || '","seq":' || v_seq::text || ',"ts":' || v_ts::text
            || ',"type":"' || p_type || '"}', 'UTF8')));
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
END
$$;

-- ---------------------------------------------------------------------------
-- 5. Dépôt chez le destinataire.
-- ---------------------------------------------------------------------------
CREATE FUNCTION deposit_reception(p_emission UUID, p_corr TEXT) RETURNS void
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
  -- Lignes du tenant de session seulement (FORCE ROW LEVEL SECURITY s'applique à api_owner).
  SELECT m.id, m.flow, m.degraded, m.file_id, m.kek_kid, m.copy_sha256, m.requested_by,
         r.recipient_tenant_id AS target, r.recipient_subject AS subject, i.modality, s.label
    INTO e
    FROM public.emission m
    JOIN public.recipient r     ON r.tenant_id = m.tenant_id AND r.id = m.recipient_id AND r.active
    JOIN public.image i         ON i.tenant_id = m.tenant_id AND i.id = m.image_id
    JOIN public.tenant_issuer s ON s.tenant_id = m.tenant_id
   WHERE m.id = p_emission AND m.tenant_id = sender;
  IF NOT FOUND
     OR p_corr IS NULL OR p_corr !~ '^[A-Za-z0-9-]{1,64}$'
     OR (SELECT count(*) FROM public.tenant t WHERE t.id IN (sender, e.target) AND t.status = 'active')
        <> (CASE WHEN sender = e.target THEN 1 ELSE 2 END)
     OR (sender <> e.target AND NOT EXISTS (
           SELECT 1 FROM public.tenant_exchange x
            WHERE x.tenant_id = sender AND x.recipient_tenant_id = e.target AND x.flow = e.flow AND x.active)) THEN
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
  VALUES (e.id, e.target, e.subject, e.label, e.flow, e.modality, e.degraded, e.file_id, e.kek_kid, e.copy_sha256);
  PERFORM set_config('medimage.tenant_id', sender::text, true);

  v_type := CASE WHEN e.degraded THEN 'COPY_ISSUED_DEGRADED' WHEN e.flow = 'recherche' THEN 'RESEARCH_EXPORT'
                 ELSE 'COPY_ISSUED' END;
  PERFORM public.audit_append(sender, v_type, e.requested_by::text, 'EMISSION:' || e.id::text, 'SUCCESS', p_corr);
  -- Chez le destinataire : ni compte ni corrélation de l'émetteur, seulement l'identifiant de la copie.
  PERFORM public.audit_append(e.target, v_type, 'system', 'RECEPTION:' || e.id::text, 'SUCCESS', '-');
END
$$;

-- ---------------------------------------------------------------------------
-- 6. Droits et propriété.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION audit_append(UUID, TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION deposit_reception(UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_append(UUID, TEXT, TEXT, TEXT, TEXT, TEXT) TO api_owner;
GRANT EXECUTE ON FUNCTION deposit_reception(UUID, TEXT) TO api_app;
GRANT SELECT (id, status) ON tenant TO api_owner;

GRANT SELECT ON emission, reception TO api_app;
GRANT INSERT (id, tenant_id, image_id, recipient_id, protocol_id, flow, degraded, requested_by, file_id, kek_kid,
              copy_sha256, copy_uid_sha256, signing_kid, proof_sha256, f_commit, token_version, profile_version,
              effective_bits, qim_delta, bits_stored, pixel_representation, signed_output) ON emission TO api_app;
GRANT SELECT ON tenant_exchange TO api_admin;
GRANT INSERT (tenant_id, recipient_tenant_id, flow, active), UPDATE (active, updated_at) ON tenant_exchange TO api_admin;

ALTER TABLE tenant_exchange OWNER TO api_owner;
ALTER TABLE emission        OWNER TO api_owner;
ALTER TABLE reception       OWNER TO api_owner;
ALTER FUNCTION emission_check_insert()        OWNER TO api_owner;
ALTER FUNCTION deposit_reception(UUID, TEXT)  OWNER TO api_owner;
ALTER FUNCTION audit_append(UUID, TEXT, TEXT, TEXT, TEXT, TEXT) OWNER TO audit_owner;
