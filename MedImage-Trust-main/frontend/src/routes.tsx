import type { ReactElement } from 'react'
import type { Role } from './api/types'
import { Admin } from './screens/Admin'
import { Alerts } from './screens/Alerts'
import { Emission } from './screens/Emission'
import { Images } from './screens/Images'
import { Import } from './screens/Import'
import { Inbox } from './screens/Inbox'
import { InboxItem } from './screens/InboxItem'
import { Journal } from './screens/Journal'
import { Keys } from './screens/Keys'
import { LeakAnalysis } from './screens/LeakAnalysis'
import { LinkExtraction } from './screens/LinkExtraction'
import { ResearchExport } from './screens/ResearchExport'
import { RoniValidation } from './screens/RoniValidation'
import { Verification } from './screens/Verification'

/**
 * Écrans (§7.4) et rôles qui les voient, d'après la matrice d'autorisation (annexe G). Affichage seulement : le
 * contrôle réel est fait par le serveur (SEC03). L'administrateur n'a aucun écran d'images, de clés ni de journal
 * (SEC10). Aucune route ne mène à un original (SEC-F05).
 */
export interface AppRoute {
  path: string
  label: string
  roles: readonly Role[]
  element: ReactElement
  nav: boolean
}

export const APP_ROUTES: readonly AppRoute[] = [
  { path: '/import', label: 'Import', roles: ['clinicien', 'specialiste'], element: <Import />, nav: true },
  { path: '/images', label: 'Images et RONI', roles: ['clinicien', 'specialiste'], element: <Images />, nav: true },
  {
    path: '/images/:imageId/roni',
    label: 'Validation de la RONI',
    roles: ['clinicien', 'specialiste'],
    element: <RoniValidation />,
    nav: false,
  },
  { path: '/emission', label: 'Émission clinique', roles: ['clinicien'], element: <Emission />, nav: true },
  {
    path: '/export-recherche',
    label: 'Export de recherche',
    roles: ['clinicien'],
    element: <ResearchExport />,
    nav: true,
  },
  { path: '/extraction', label: 'Extraction du lien', roles: ['clinicien'], element: <LinkExtraction />, nav: true },
  { path: '/reception', label: 'Boîte de réception', roles: ['specialiste', 'chercheur'], element: <Inbox />, nav: true },
  {
    path: '/reception/:emissionId',
    label: 'Copie reçue',
    roles: ['specialiste', 'chercheur'],
    element: <InboxItem />,
    nav: false,
  },
  {
    path: '/verification',
    label: 'Vérification',
    roles: ['specialiste', 'responsable_securite'],
    element: <Verification />,
    nav: true,
  },
  { path: '/analyse', label: 'Analyse de copie', roles: ['responsable_securite'], element: <LeakAnalysis />, nav: true },
  { path: '/alertes', label: 'Alertes', roles: ['responsable_securite'], element: <Alerts />, nav: true },
  { path: '/journal', label: 'Journal', roles: ['responsable_securite'], element: <Journal />, nav: true },
  { path: '/cles', label: 'Clés', roles: ['responsable_securite'], element: <Keys />, nav: true },
  { path: '/administration', label: 'Administration', roles: ['administrateur'], element: <Admin />, nav: true },
]
