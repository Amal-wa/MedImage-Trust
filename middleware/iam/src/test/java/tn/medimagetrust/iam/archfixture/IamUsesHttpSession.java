package tn.medimagetrust.iam.archfixture;

import jakarta.servlet.http.HttpServletRequest;

/** Violation volontaire de la règle 15 : une classe d'iam qui garde un état dans une session HTTP. */
public final class IamUsesHttpSession {
    private IamUsesHttpSession() {}

    static void remember(HttpServletRequest request, String value) {
        request.getSession(true).setAttribute("etat", value);
    }
}
