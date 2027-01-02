-- =============================================================================
-- MedImage-Trust : émission dégradée permise par défaut. Après V18__alerte_qualification.sql. PostgreSQL 18.
-- Exigences RM05, AC09, F09 : une image non marquable peut partir en flux clinique, sans marque, avec avertissement,
-- journalisation et alerte, car la disponibilité pour le patient prime. En recherche, elle reste refusée.
--
--   1. établissement déclaré : sa politique est créée aussitôt, émission dégradée permise ;
--   2. établissements déjà déclarés qui n'ont aucune politique : même valeur.
--
-- Inchangé : accord explicite de la personne à chaque demande, alerte écrite avec le dépôt, texte incrusté interdit par
-- défaut (V10), refus possible par l'établissement destinataire. Une politique déjà enregistrée n'est pas modifiée : un
-- « non » peut être un choix de l'établissement. Aucune ligne dans tenant_policy : toujours refusé (échec fermé).
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.alerte_qualification') IS NULL THEN
    RAISE EXCEPTION 'V19__emission_degradee_permise : V18__alerte_qualification.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Nouvel établissement. Droits de l'appelant (api_admin), qui a déjà l'insertion sur tenant_policy ; la sécurité au
--    niveau des lignes s'applique. Les fonctions de V14 et V17 trouvent ensuite cette ligne et n'en créent pas d'autre.
-- ---------------------------------------------------------------------------
CREATE FUNCTION tenant_issuer_default_policy() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  INSERT INTO public.tenant_policy (tenant_id, degraded_emission_allowed) VALUES (NEW.tenant_id, true);
  RETURN NULL;
END
$$;
CREATE TRIGGER tenant_issuer_policy AFTER INSERT ON tenant_issuer
  FOR EACH ROW EXECUTE FUNCTION tenant_issuer_default_policy();

-- ---------------------------------------------------------------------------
-- 2. Établissements déjà déclarés, sans politique. FORCE ROW LEVEL SECURITY vaut aussi pour le propriétaire des
--    migrations : chaque établissement à son tour (réglage local), puis le réglage précédent est rétabli.
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  previous TEXT := current_setting('medimage.tenant_id', true);
  t        UUID;
BEGIN
  FOR t IN SELECT i.tenant_id FROM public.tenant_issuer i ORDER BY i.tenant_id LOOP
    PERFORM set_config('medimage.tenant_id', t::text, true);
    INSERT INTO public.tenant_policy (tenant_id, degraded_emission_allowed) VALUES (t, true)
      ON CONFLICT (tenant_id) DO NOTHING;
  END LOOP;
  PERFORM set_config('medimage.tenant_id', coalesce(previous, ''), true);
END
$$;

COMMENT ON COLUMN tenant_policy.degraded_emission_allowed IS
  'Copie non marquée permise en flux clinique pour une image non marquable (RM05) ; vrai à la déclaration de l''établissement.';

ALTER FUNCTION tenant_issuer_default_policy() OWNER TO api_owner;
