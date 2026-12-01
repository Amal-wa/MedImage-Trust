package tn.medimagetrust.iam.archfixture;

import tn.medimagetrust.dicom.IamArchFixtureDicom;

/** Violation volontaire de la règle 6 : une classe d'iam qui dépend de dicom (package d'api). */
public final class IamToDicom {
    public int use() {
        return IamArchFixtureDicom.value();
    }
}
