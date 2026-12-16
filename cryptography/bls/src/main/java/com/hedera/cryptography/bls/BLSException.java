// SPDX-License-Identifier: Apache-2.0
package com.hedera.cryptography.bls;

/// An exception thrown when a native BLS method fails.
public class BLSException extends RuntimeException {
    public final int haltCode;

    /// Create BLSException with a halt code.
    /// The halt code refers to the 1-based ordinal of a BlsHalt enum constant
    /// defined in the common.rs file in Rust.
    public BLSException(int code) {
        super("BlsHalt error code: " + code);
        haltCode = code;
    }

    /// Create BLSException with a cause.
    public BLSException(Throwable cause) {
        super(cause);
        haltCode = -1;
    }
}
