package tn.medimagetrust.iam.archfixture;

import tn.medimagetrust.stego.IamArchFixtureStego;

/** Violation volontaire de la règle 6 : une classe d'iam qui dépend de stego (package d'api). */
public final class IamToStego {
    public int use() {
        return IamArchFixtureStego.value();
    }
}
