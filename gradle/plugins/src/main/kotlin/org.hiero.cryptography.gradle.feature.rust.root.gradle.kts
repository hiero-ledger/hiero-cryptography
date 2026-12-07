// SPDX-License-Identifier: Apache-2.0
import org.hiero.gradle.environment.EnvAccess
import org.hiero.cryptography.gradle.extensions.CargoExtension
import org.hiero.cryptography.gradle.extensions.CargoToolchain
import org.hiero.cryptography.gradle.tasks.CargoToolchainInstallTask

fun errorMissingVersion(key: String) = provider {
    throw RuntimeException("No '$key' version defined in 'gradle/toolchain-versions.properties'")
}

tasks.register<CargoToolchainInstallTask>("installCargoToolchains") {
    description = "Installs Rust and toolchain components required for cross-compilation"

    val versions = EnvAccess.toolchainVersions(layout.projectDirectory, providers, objects)
    val ci = providers.environmentVariable("CI")

    rustVersion.convention(versions.getting("rust").orElse(errorMissingVersion("rust")))
    cargoZigbuildVersion.convention(
        versions.getting("cargo-zigbuild").orElse(errorMissingVersion("cargo-zigbuild"))
    )
    zigVersion.convention(versions.getting("zig").orElse(errorMissingVersion("zig")))
    xwinVersion.convention(versions.getting("xwin").orElse(errorMissingVersion("xwin")))

    // Track host system as input as the task output differs between operating systems
    hostOperatingSystem.set(CargoExtension.hostOs())
    hostArchitecture.set(CargoExtension.hostArch())
    packageAllTargets.set(
        providers.gradleProperty("packageAllTargets").orElse(ci).getOrElse("false").toBoolean()
    )

    toolchains.convention(CargoToolchain.entries)
    destinationDirectory.convention(layout.buildDirectory.dir("rust-toolchains"))

    if (EnvAccess.isCiServer(providers)) {
        // Disable, due to 'Could not load entry ... from remote build cache: Read timed out'
        outputs.cacheIf { false }
    }
}
