package com.pila.credential.didv1;

/** DID types. Go's type is a free string and is not validated, so these are plain constants. */
public final class DIDType {
    public static final String ITEM = "item";
    public static final String PEOPLE = "people";
    public static final String LOCATION = "location";
    public static final String ACTIVITY = "activity";

    private DIDType() {
    }
}
