import { useEffect, useState } from 'react'
import { apiJson, apiPath } from '../api/client'
import type { Image, PageImages } from '../api/types'
import { imageLabel } from '../ui/libelles'
import { MorePages } from '../ui/MorePages'
import { usePages } from '../ui/usePages'

export const imagesOf = (page: PageImages): Image[] => page.images

const traitee = (i: Image) => i.etat === 'marquable' || i.etat === 'non_marquable'

/**
 * Choix d'une image déjà analysée. Le bouton « Afficher plus d'images » donne accès à toutes les pages ; l'image
 * demandée par l'adresse (`initialId`) est lue à part, car elle peut être sur une page suivante.
 */
export function ImageSelect({
  id,
  value,
  initialId,
  onChange,
}: {
  id: string
  value: Image | null
  initialId?: string
  onChange: (image: Image | null) => void
}) {
  const pages = usePages('/images', imagesOf)
  const [demandee, setDemandee] = useState<Image | null>(null)

  useEffect(() => {
    if (!initialId) return
    let live = true
    apiJson<Image>(apiPath`/images/${initialId}`).then(
      (i) => {
        if (!live || !traitee(i)) return
        setDemandee(i)
        onChange(i)
      },
      // Introuvable : aucune présélection, la liste reste utilisable.
      () => undefined,
    )
    return () => {
      live = false
    }
  }, [initialId, onChange])

  const choix = pages.rows.filter(traitee)
  if (demandee && !choix.some((i) => i.id === demandee.id)) choix.unshift(demandee)
  return (
    <div className="field">
      <label htmlFor={id}>Image</label>
      <select id={id} value={value?.id ?? ''} onChange={(e) => onChange(choix.find((i) => i.id === e.target.value) ?? null)}>
        <option value="">— choisir —</option>
        {choix.map((i) => (
          <option key={i.id} value={i.id}>
            {imageLabel(i)}
            {i.etat === 'non_marquable' ? ' (non marquable)' : ''}
          </option>
        ))}
      </select>
      <MorePages pages={pages} label="Afficher plus d’images" />
    </div>
  )
}
