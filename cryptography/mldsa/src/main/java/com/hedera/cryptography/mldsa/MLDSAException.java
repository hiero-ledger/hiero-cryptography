// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.mldsa;

/// An exception thrown when a native function call fails,
/// either with a non-zero return code, or a `cause` Throwable.
public class MLDSAException extends RuntimeException {
    public final int code;

    /// New exception with return code.
    public MLDSAException(int code) {
        this.code = code;
        super("MLDSA return code " + code);
    }

    /// New exception with a cause.
    public MLDSAException(Throwable cause) {
        this.code = -1;
        super(cause);
    }
}
