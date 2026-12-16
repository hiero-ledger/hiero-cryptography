// SPDX-License-Identifier: Apache-2.0
val junit5 = "6.1.3"
val mockito = "5.25.0"
val bouncycastle = "1.87"

dependencies.constraints {
    api("org.junit.jupiter:junit-jupiter-api:$junit5") { because("org.junit.jupiter.api") }
    api("org.junit.jupiter:junit-jupiter-engine:$junit5") { because("org.junit.jupiter.engine") }
    api("org.mockito:mockito-core:$mockito") { because("org.mockito") }
    api("org.bouncycastle:bcpkix-jdk18on:$bouncycastle") { because("org.bouncycastle.pkix") }
    api("org.bouncycastle:bcprov-jdk18on:$bouncycastle") { because("org.bouncycastle.provider") }

    // Tests/JMH only:
    api("com.goterl:lazysodium-java:5.2.0") { because("com.goterl.lazysodium") }
    api("com.hedera.pbj:pbj-runtime:0.16.7") { because("com.hedera.pbj.runtime") }
    api("org.hyperledger.besu:secp256k1:1.4.2") {
        because("org.hyperledger.besu.nativelib.secp256k1")
    }
    api("org.hyperledger.besu:gnark:2.0.0")
}
