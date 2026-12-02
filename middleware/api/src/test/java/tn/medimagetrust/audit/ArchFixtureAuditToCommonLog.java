package tn.medimagetrust.audit;

import tn.medimagetrust.common.log.SafeLog;

/** Violation volontaire de la règle 4 (sources de test) : audit qui dépend de common.log, hors de common.audit. */
public final class ArchFixtureAuditToCommonLog {
    public void log() {
        SafeLog.info("fixture");
    }
}
