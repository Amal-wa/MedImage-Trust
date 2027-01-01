import { useEffect, useState } from 'react'
import { loadEtablissements, type Etablissement } from '../config/etablissements'

/** Liste des établissements : null pendant la lecture, 'erreur' si elle est indisponible. */
export function useEtablissements(): readonly Etablissement[] | 'erreur' | null {
  const [liste, setListe] = useState<readonly Etablissement[] | 'erreur' | null>(null)
  useEffect(() => {
    let live = true
    loadEtablissements().then(
      (l) => live && setListe(l),
      () => live && setListe('erreur'),
    )
    return () => {
      live = false
    }
  }, [])
  return liste
}
