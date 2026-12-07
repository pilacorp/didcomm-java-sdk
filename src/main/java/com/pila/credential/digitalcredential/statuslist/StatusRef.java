package com.pila.credential.digitalcredential.statuslist;

import com.pila.credential.digitalcredential.internal.Uris;
import com.pila.credential.jose.JoseException;

/** A credential's {@code status.status_list} reference. */
public record StatusRef(String uri, long index) {
    public void validate() throws JoseException {
        if (uri == null || !Uris.check(uri)) {
            throw new JoseException(JoseException.Code.INVALID_ARGUMENT, "statuslist: Ref uri is not a URI");
        }
        if (index < 0) {
            throw new JoseException(JoseException.Code.INVALID_ARGUMENT, "statuslist: Ref index is negative");
        }
    }
}
