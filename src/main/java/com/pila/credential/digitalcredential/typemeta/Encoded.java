package com.pila.credential.digitalcredential.typemeta;

import static com.pila.credential.digitalcredential.typemeta.TypeMetadataException.Kind;

/** A validated Type Metadata document and the exact bytes to serve. */
public final class Encoded {
    private final String vct;
    private final byte[] bytes;

    private Encoded(String vct, byte[] bytes) {
        this.vct = vct;
        this.bytes = bytes;
    }

    /** Validates a document the publisher already has as bytes, which are kept unchanged. */
    public static Encoded parse(byte[] document) throws TypeMetadataException {
        byte[] b = document.clone();
        DocumentReader d = DocumentReader.read(b);
        if (d.vct.isEmpty()) {
            throw new TypeMetadataException(Kind.INVALID, "vct is empty");
        }
        if (d.extendsType == null && d.hasExtendsIntegrity) {
            throw new TypeMetadataException(Kind.INVALID, "extends#integrity without extends");
        }
        DocumentReader.checkSvgIds(d.claims());
        return new Encoded(d.vct, b);
    }

    public String vct() {
        return vct;
    }

    public byte[] bytes() {
        return bytes.clone();
    }

    public String integrity() {
        return TypeMetadata.integrity(bytes);
    }
}
