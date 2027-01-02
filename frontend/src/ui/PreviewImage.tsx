import { useEffect, useState } from 'react'
import { apiBlob } from '../api/client'
import { createObjectUrl, revokeObjectUrl } from './objectUrls'
import { ErrorNotice } from './ErrorNotice'
import { Notice } from './Notice'

/**
 * Aperçu PNG rendu par le serveur, chargé par fetch authentifié (no-store) et affiché par une URL blob: révoquée au
 * démontage : aucune image dans un cache ni un stockage (SEC04, MT19). Toujours étiqueté « aperçu non diagnostique ».
 * `overlayPath` : masque PNG de la RONI superposé (validation de la RONI, SEC-M02).
 * `onShown` : l'aperçu de `path` est affiché ; il peut servir de base à une attestation.
 */
interface Loaded {
  key: string
  image?: string
  overlay?: string
  error?: unknown
}

async function loadPng(path: string): Promise<string> {
  const blob = await apiBlob(path, 'image/png')
  if (blob.type && blob.type !== 'image/png') throw new Error('type inattendu')
  return createObjectUrl(blob.type ? blob : new Blob([blob], { type: 'image/png' }))
}

export function PreviewImage(props: { path: string; alt: string; overlayPath?: string; showOverlay?: boolean; onShown?: (path: string) => void }) {
  const { path, alt, overlayPath, showOverlay = true, onShown } = props
  const key = `${path}|${overlayPath ?? ''}`
  const [loaded, setLoaded] = useState<Loaded | null>(null)
  useEffect(() => {
    let live = true
    const made: string[] = []
    // Démonté pendant le chargement : l'URL est révoquée aussitôt et le masque n'est pas demandé.
    const load = async (p: string): Promise<string | undefined> => {
      if (!live) return undefined
      const url = await loadPng(p)
      if (live) made.push(url)
      else revokeObjectUrl(url)
      return url
    }
    void (async () => {
      try {
        const image = await load(path)
        const overlay = overlayPath ? await load(overlayPath) : undefined
        if (live) setLoaded({ key, image, overlay })
      } catch (error) {
        if (live) setLoaded({ key, error })
      }
    })()
    return () => {
      live = false
      for (const u of made) revokeObjectUrl(u)
    }
  }, [path, overlayPath, key])

  const current = loaded?.key === key ? loaded : null
  return (
    <figure className="preview" data-testid="preview">
      <figcaption className="preview-label">
        <strong>Aperçu non diagnostique</strong> — image 8 bits fenêtrée, rendue par le serveur. Ne pas utiliser
        pour le diagnostic.
      </figcaption>
      {!current && <Notice kind="operation">Chargement de l&apos;aperçu…</Notice>}
      {current?.error !== undefined && <ErrorNotice error={current.error} />}
      {current?.image && (
        <div className="preview-stack">
          <img src={current.image} alt={alt} onLoad={() => onShown?.(path)} />
          {current.overlay && showOverlay && (
            <img className="preview-overlay" src={current.overlay} alt="" aria-hidden="true" data-testid="roni-overlay" />
          )}
        </div>
      )}
    </figure>
  )
}
