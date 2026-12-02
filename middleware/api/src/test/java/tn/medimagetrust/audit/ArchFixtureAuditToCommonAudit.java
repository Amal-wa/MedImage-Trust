package tn.medimagetrust.audit;

import tn.medimagetrust.common.audit.AuditChainFormat;

/** Dépendance permise par la règle 4 (sources de test) : audit vers common.audit. */
public final class ArchFixtureAuditToCommonAudit {
    public byte[] label() {
        return AuditChainFormat.label();
    }
}
