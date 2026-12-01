package tn.medimagetrust.iam.archfixture;

import tn.medimagetrust.reporting.IamArchFixtureFuturePackage;

/** Violation volontaire de la règle 6 : une classe d'iam qui dépend d'un futur package d'api. */
public final class IamToFuturePackage {
    public int use() {
        return IamArchFixtureFuturePackage.value();
    }
}
