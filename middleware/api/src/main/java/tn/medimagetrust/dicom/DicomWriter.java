package tn.medimagetrust.dicom;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import org.dcm4che3.data.Attributes;
import org.dcm4che3.data.Sequence;
import org.dcm4che3.data.Tag;
import org.dcm4che3.data.UID;
import org.dcm4che3.data.VR;
import org.dcm4che3.io.DicomOutputStream;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.PixelImage;

/**
 * Écriture d'une copie marquée (SEC-D07, SEC-M03).
 *
 * <p>Le fichier est <strong>reconstruit</strong> à partir des attributs analysés par {@link DicomReader} et des pixels
 * marqués ; aucun octet brut du fichier de l'utilisateur n'est recopié :</p>
 * <ul>
 *   <li>préambule de 128 octets nuls, puis {@code DICM} et des méta-informations régénérées ;</li>
 *   <li>syntaxe de sortie toujours Explicit VR Little Endian ;</li>
 *   <li>éléments privés (groupe impair) retirés à tous les niveaux, ainsi que les éléments de représentation {@code UN}
 *       (contenu non interprétable, donc non contrôlable) et ceux des groupes {@code 0000} à {@code 0007} ;</li>
 *   <li>{@code Smallest/LargestImagePixelValue} et {@code Smallest/LargestPixelValueInSeries} retirés : les valeurs
 *       extrêmes changent avec le marquage (attributs de type 3) ;</li>
 *   <li>nouveau {@code SOPInstanceUID} {@code 2.25.<entier d'un UUID aléatoire>} ;</li>
 *   <li>copie clinique : image déclarée dérivée, avec la référence de sa source (PS3.3 C.7.6.1.1.2 et C.12.4.1.1), voir
 *       {@link #derived}. Copie de recherche : aucune référence, l'en-tête est celui de {@link ResearchHeader} ;</li>
 *   <li>rien après les données de pixels : les octets de fin du fichier d'origine ne sont jamais lus.</li>
 * </ul>
 *
 * <p>En mode non signé, tous les attributs d'interprétation (dont {@code BitsAllocated}, {@code BitsStored},
 * {@code HighBit}, {@code PixelRepresentation}, la photométrie, le rescale, le fenêtrage) sont identiques. En mode signé
 * ({@link EmbeddingResult#signedOutput()}), seuls {@code PixelRepresentation = 1}, {@code BitsAllocated = 16},
 * {@code BitsStored = 16} et {@code HighBit = 15} changent (dérogation SEC-M03 c) : un original 8 bits est réécrit sur
 * 2 octets par pixel, et {@code PixelPaddingValue} passe en {@code SS} avec la même valeur.</p>
 *
 * <p>Valeur écrite : valeur de l'embedding moins {@link DicomImage#storedValueOffset()}, soit exactement la valeur
 * stockée d'origine pour tout pixel non modifié.</p>
 */
public final class DicomWriter {
    /** Racine des UID tirés d'un UUID (PS3.5 B.2). */
    static final String UUID_ROOT = "2.25.";
    private static final int CHUNK = 64 * 1024;

    /** {@code DerivationDescription} : textes fixes, en ASCII, lisibles quel que soit le jeu de caractères du fichier. */
    static final String MARKED = "Copie MedImage-Trust : marques inserees hors de la zone diagnostique";
    static final String UNMARKED = "Copie MedImage-Trust : pixels identiques a la source";
    /** Longueur maximale de la représentation ST (PS3.5). */
    private static final int MAX_DESCRIPTION = 1024;

    /** Attributs de valeurs extrêmes, retirés de la copie. */
    static final Set<Integer> EXTREME_VALUE_TAGS = Set.of(Tag.SmallestImagePixelValue, Tag.LargestImagePixelValue,
            Tag.SmallestPixelValueInSeries, Tag.LargestPixelValueInSeries);

    private final Supplier<String> uids;

    public DicomWriter() {
        this(DicomWriter::newUid);
    }

    /** Source des nouveaux {@code SOPInstanceUID} donnée (tests : toutes les longueurs possibles). */
    DicomWriter(Supplier<String> uids) {
        this.uids = Objects.requireNonNull(uids, "uids");
    }

    /**
     * Écrit la copie marquée.
     *
     * @param original fichier lu par {@link DicomReader}, marquable
     * @param marked   résultat de l'émission sur {@code original.image()}
     * @param out      flux de sortie (non fermé)
     * @return le nouveau {@code SOPInstanceUID} de la copie
     * @throws IllegalArgumentException original non marquable, ou résultat qui ne correspond pas à l'original
     * @throws IOException              erreur d'écriture
     */
    public String writeCopy(DicomImage original, EmbeddingResult marked, OutputStream out) throws IOException {
        Objects.requireNonNull(original, "original");
        return writeMarked(original, derived(original, MARKED), marked, false, out);
    }

    /**
     * Écrit une copie marquée pour la recherche : en-tête nettoyé et contrôlé par {@link ResearchHeader}, pixels et
     * attributs d'interprétation comme {@link #writeCopy}.
     *
     * @param pseudonyms 16 octets stables pour un UID d'origine, sans lien calculable avec lui
     * @throws ResearchHeader.ResidualIdentifierException identifiant restant ; rien n'est utilisable dans {@code out}
     */
    public String writeResearchCopy(DicomImage original, EmbeddingResult marked, Function<String, byte[]> pseudonyms,
                                    OutputStream out) throws IOException {
        Objects.requireNonNull(original, "original");
        Objects.requireNonNull(pseudonyms, "pseudonymes");
        return writeMarked(original, ResearchHeader.clean(original.dataset(), pseudonyms), marked, true, out);
    }

    private String writeMarked(DicomImage original, Attributes ds, EmbeddingResult marked, boolean research,
                                      OutputStream out) throws IOException {
        Objects.requireNonNull(marked, "copie marquée");
        Objects.requireNonNull(out, "flux de sortie");
        if (!original.markability().markable()) {
            throw new IllegalArgumentException("original non marquable");
        }
        PixelImage image = marked.image();
        if (image.rows() != original.rows() || image.cols() != original.cols()
                || marked.bitsStored() != original.bitsStored()) {
            throw new IllegalArgumentException("copie marquée sans rapport avec l'original");
        }

        String sopInstanceUid = uids.get();
        ds.setString(Tag.SOPInstanceUID, VR.UI, sopInstanceUid);
        boolean signed = marked.signedOutput();
        int bitsAllocated = original.bitsAllocated();
        boolean outputSigned16 = false;
        if (signed) {
            EmbeddingResult.PixelAttributes a = marked.pixelAttributes().orElseThrow();
            ds.setInt(Tag.PixelRepresentation, VR.US, a.pixelRepresentation());
            ds.setInt(Tag.BitsAllocated, VR.US, a.bitsAllocated());
            ds.setInt(Tag.BitsStored, VR.US, a.bitsStored());
            ds.setInt(Tag.HighBit, VR.US, a.highBit());
            original.pixelPaddingValue().ifPresent(v -> ds.setInt(Tag.PixelPaddingValue, VR.SS, v));
            bitsAllocated = a.bitsAllocated();
            outputSigned16 = true;
        }
        if (research) {
            ResearchHeader.check(ds);
        }
        write(original, ds, image, bitsAllocated, outputSigned16, out);
        return sopInstanceUid;
    }

    /**
     * Écrit une copie <strong>non marquée</strong> (mode dégradé, SEC-D08) : mêmes pixels et mêmes attributs
     * d'interprétation, fichier reconstruit et filtré comme une copie marquée, nouvel identifiant. Ce n'est jamais le
     * fichier d'origine (SEC-F05).
     *
     * @return le nouveau {@code SOPInstanceUID} de la copie
     * @throws IOException erreur d'écriture
     */
    public String writeUnmarkedCopy(DicomImage original, OutputStream out) throws IOException {
        Objects.requireNonNull(original, "original");
        Objects.requireNonNull(out, "flux de sortie");
        Attributes ds = derived(original, UNMARKED);
        String sopInstanceUid = uids.get();
        ds.setString(Tag.SOPInstanceUID, VR.UI, sopInstanceUid);
        write(original, ds, original.image(), original.bitsAllocated(), false, out);
        return sopInstanceUid;
    }

    /**
     * En-tête filtré d'une copie clinique, déclarée dérivée :
     * <ul>
     *   <li>{@code ImageType} : première valeur {@code DERIVED}, les autres gardées ({@code SECONDARY} si la source n'en a pas) ;</li>
     *   <li>{@code DerivationDescription} : {@code description}, après le texte de la source s'il y en a un ;</li>
     *   <li>{@code SourceImageSequence} : un seul élément, la classe et l'identifiant de la source, avec son rôle (CID 7202,
     *       « Source image for image processing operation »). Il remplace celui de la source, qui désignait ses propres sources.</li>
     * </ul>
     */
    static Attributes derived(DicomImage original, String description) {
        Attributes source = original.dataset();
        Attributes ds = sanitizedCopy(source);
        String[] type = ds.getStrings(Tag.ImageType);
        if (type == null || type.length < 2) {
            type = new String[] {"DERIVED", "SECONDARY"};
        } else {
            type = type.clone();
            type[0] = "DERIVED";
        }
        ds.setString(Tag.ImageType, VR.CS, type);
        String before = ds.getString(Tag.DerivationDescription);
        String both = before == null ? description : before + " | " + description;
        ds.setString(Tag.DerivationDescription, VR.ST, both.length() <= MAX_DESCRIPTION ? both : description);

        Attributes role = new Attributes(ds.bigEndian());
        role.setString(Tag.CodeValue, VR.SH, "121322");
        role.setString(Tag.CodingSchemeDesignator, VR.SH, "DCM");
        role.setString(Tag.CodeMeaning, VR.LO, "Source image for image processing operation");
        Attributes reference = new Attributes(ds.bigEndian());
        reference.setString(Tag.ReferencedSOPClassUID, VR.UI, source.getString(Tag.SOPClassUID));
        reference.setString(Tag.ReferencedSOPInstanceUID, VR.UI, original.sopInstanceUid());
        reference.newSequence(Tag.PurposeOfReferenceCodeSequence, 1).add(role);
        ds.newSequence(Tag.SourceImageSequence, 1).add(reference);
        return ds;
    }

    private static void write(DicomImage original, Attributes ds, PixelImage image, int bitsAllocated,
                              boolean outputSigned16, OutputStream out) throws IOException {
        Attributes fmi = ds.createFileMetaInformation(UID.ExplicitVRLittleEndian);

        int offset = original.storedValueOffset();
        int bytesPerPixel = bitsAllocated / 8;
        long count = (long) image.pixelCount() * bytesPerPixel;
        int length = Math.toIntExact(count + (count & 1));
        try (DicomOutputStream dos = new DicomOutputStream(new NonClosing(out), UID.ExplicitVRLittleEndian)) {
            dos.writeDataset(fmi, ds);
            dos.writeHeader(Tag.PixelData, bytesPerPixel == 2 ? VR.OW : VR.OB, length);
            writePixels(dos, image, offset, bytesPerPixel, outputSigned16);
            if ((count & 1) == 1) {
                dos.write(0);
            }
            dos.finish();
        }
    }

    private static void writePixels(OutputStream dos, PixelImage image, int offset, int bytesPerPixel,
                                    boolean signed16) throws IOException {
        ByteBuffer chunk = ByteBuffer.allocate(CHUNK);
        int n = image.pixelCount();
        for (int i = 0; i < n; i++) {
            int stored = image.pixel(i) - offset;
            if (bytesPerPixel == 2) {
                if (signed16 ? stored < Short.MIN_VALUE || stored > Short.MAX_VALUE : stored < -0x8000 || stored > 0xFFFF) {
                    throw new IllegalStateException("valeur non représentable"); // exclu par le contrôle final
                }
                chunk.put((byte) stored);
                chunk.put((byte) (stored >> 8));
            } else {
                chunk.put((byte) stored);
            }
            if (chunk.remaining() < 2) {
                dos.write(chunk.array(), 0, chunk.position());
                chunk.clear();
            }
        }
        dos.write(chunk.array(), 0, chunk.position());
    }

    /** {@code 2.25.<entier non signé des 128 bits d'un UUID aléatoire>} (PS3.5 B.2). */
    static String newUid() {
        UUID uuid = UUID.randomUUID();
        ByteBuffer b = ByteBuffer.allocate(16);
        b.putLong(uuid.getMostSignificantBits());
        b.putLong(uuid.getLeastSignificantBits());
        return uid(b.array());
    }

    /** {@code 2.25.<entier non signé de 16 octets>}. */
    static String uid(byte[] id16) {
        if (id16.length != 16) {
            throw new IllegalArgumentException("16 octets attendus");
        }
        return UUID_ROOT + new BigInteger(1, id16);
    }

    /**
     * Copie filtrée, à tous les niveaux de séquence : ni élément privé, ni {@code UN}, ni groupes {@code 0000} à
     * {@code 0007}, ni données de pixels ou au-delà, ni valeurs extrêmes. L'original n'est pas modifié.
     */
    static Attributes sanitizedCopy(Attributes src) {
        Attributes dst = new Attributes(src.bigEndian(), src.size());
        for (int tag : src.tags()) {
            int group = tag >>> 16;
            VR vr = src.getVR(tag);
            if ((group & 1) == 1 || group < 0x0008 || Integer.compareUnsigned(tag, Tag.PixelData) >= 0
                    || vr == null || vr == VR.UN || EXTREME_VALUE_TAGS.contains(tag)) {
                continue;
            }
            if (vr == VR.SQ) {
                Sequence items = src.getSequence(tag);
                Sequence copy = dst.newSequence(tag, items == null ? 0 : items.size());
                if (items != null) {
                    for (Attributes item : items) {
                        copy.add(sanitizedCopy(item));
                    }
                }
            } else {
                dst.setValue(tag, vr, src.getValue(tag));
            }
        }
        return dst;
    }

    /** Laisse le flux de l'appelant ouvert. */
    private static final class NonClosing extends FilterOutputStream {
        NonClosing(OutputStream out) { super(out); }

        @Override
        public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); }

        @Override
        public void close() throws IOException { out.flush(); }
    }
}
