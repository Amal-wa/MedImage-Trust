package tn.medimagetrust.api.rest;

import tn.medimagetrust.audit.Alert;
import tn.medimagetrust.audit.AlertSink;
import tn.medimagetrust.common.log.SafeLog;

/**
 * Signale une alerte dans le journal du serveur : sa règle et le numéro de l'entrée, jamais
 * le compte. L'alerte elle-même est dans la chaîne d'audit.
 */
final class AlertLog implements AlertSink {

    @Override
    public void raise(Alert alert) {
        SafeLog.warn("Alerte de sécurité {0} : entrée {1} du journal d'audit", alert.rule(), alert.seq());
    }
}
