// SPDX-License-Identifier: Apache-2.0
package org.hiero.cryptography.gradle.tasks

import java.io.File
import javax.inject.Inject
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.FileSystemOperations
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.logging.LogLevel
import org.gradle.api.provider.Property
import org.gradle.api.tasks.CacheableTask
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.nativeplatform.OperatingSystemFamily.LINUX
import org.gradle.process.ExecOperations
import org.hiero.cryptography.gradle.extensions.CargoToolchain

@CacheableTask
abstract class CargoBuildTask : DefaultTask() {

    @get:Input abstract val libname: Property<String>
    @get:Input abstract val appname: Property<String>

    @get:Input abstract val javaPackage: Property<String>

    @get:Input abstract val release: Property<Boolean>

    @get:Input abstract val toolchain: Property<CargoToolchain>

    /** Track Rust versions as inputs */
    @get:Input abstract val rustVersion: Property<String>

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val cargoToml: RegularFileProperty

    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.NAME_ONLY)
    abstract val sourcesDirectory: DirectoryProperty

    @get:OutputDirectory abstract val destinationDirectory: DirectoryProperty

    @get:Inject protected abstract val exec: ExecOperations

    @get:Inject protected abstract val files: FileSystemOperations

    @TaskAction
    fun build() {
        buildForTarget(toolchain.get().os == LINUX)

        val profile = if (release.get()) "release" else "debug"
        val cargoOutputDir =
            File(
                cargoToml.get().asFile.parent,
                "target/${toolchain.get().targetWithoutVersion()}/${profile}",
            )

        if (libname.get().isNotBlank()) {
            files.sync {
                val baseFolder = javaPackage.get().replace('.', '/')
                val targetFolder = baseFolder + "/" + libname.get() + "/" + toolchain.get().folder

                from(cargoOutputDir)
                into(destinationDirectory.dir(targetFolder))

                include("lib${libname.get()}.so")
                include("lib${libname.get()}.dylib")
                include("${libname.get()}.dll")
            }
        }

        if (appname.get().isNotBlank()) {
            files.sync {
                val baseFolder = javaPackage.get().replace('.', '/')
                val targetFolder = baseFolder + "/" + appname.get() + "/" + toolchain.get().folder

                from(cargoOutputDir)
                into(destinationDirectory.dir(targetFolder))

                include(appname.get())
                include("${appname.get()}.exe")
            }
        }
    }

    private fun buildForTarget(buildsForLinux: Boolean) {
        val buildCommand = if (buildsForLinux) "build" else "zigbuild"
        exec.exec {
            workingDir = cargoToml.get().asFile.parentFile

            commandLine = listOf("cargo", buildCommand, "--target=${toolchain.get().target}")

            if (release.get()) {
                args("--release")
            }
            if (logger.isEnabled(LogLevel.INFO)) {
                // For '--info' logging, turn on '--verbose'
                args("--verbose")
            }
        }
    }
}
