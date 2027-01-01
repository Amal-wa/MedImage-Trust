import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { App } from './App'
import { wireSession } from './auth/wiring'
import { canonicalLocation } from './config'
import { registerServiceWorker } from './sw/register'
import './styles.css'

async function start(): Promise<void> {
  // Origine canonique (https://www.<domaine>) : seule origine acceptée par iam pour la connexion.
  const canonical = canonicalLocation(window.location)
  if (canonical) {
    window.location.replace(canonical)
    return
  }
  if (import.meta.env.MODE === 'mock') {
    // Mocks MSW (données synthétiques, SEC-P02) : jamais inclus dans le build de production.
    const { startMocks } = await import('./mocks/browser')
    await startMocks()
  } else {
    registerServiceWorker()
  }
  wireSession()
  const root = document.getElementById('root')
  if (!root) throw new Error('élément racine absent')
  createRoot(root).render(
    <StrictMode>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </StrictMode>,
  )
}

void start()
