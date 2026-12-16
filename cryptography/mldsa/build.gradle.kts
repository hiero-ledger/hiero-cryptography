// SPDX-License-Identifier: Apache-2.0
import org.gradle.api.internal.file.FileOperations
import org.gradle.internal.extensions.stdlib.capitalized
import org.gradle.kotlin.dsl.named
import org.gradle.kotlin.dsl.register
import org.gradle.kotlin.dsl.registerIfAbsent
import org.hiero.gradle.services.TaskLockService
import org.hiero.gradle.tasks.GitClone

plugins {
    id("org.hiero.gradle.module.library")
    id("org.hiero.gradle.feature.benchmark")
}

jmhModuleInfo {
    requires("com.hedera.cryptography.mldsa")
}

testModuleInfo {
    requires("org.junit.jupiter.api")
    requires("org.junit.jupiter.params")
}

tasks.test {
    jvmArgs("--enable-native-access=com.hedera.common.nativesupport,com.hedera.cryptography.mldsa")
}

val mldsaNativeDir = layout.projectDirectory.dir("build/mldsa-native")
val cCodeDir = layout.projectDirectory.dir("src/main/c")
val libBuildDir = layout.buildDirectory.dir("mldsa-native-output")
val libOutputDir = layout.buildDirectory.dir("mldsa-native-resources")

tasks.register<GitClone>("cloneMldsaNative") {
    url = "https://github.com/pq-code-package/mldsa-native.git"
    // The commit hash corresponding to the v2.1.0 tag as of 2026-12-14:
    tag = "c9999d77599a9f0f0281ad745ad59a83f177b22c"
    localCloneDirectory = mldsaNativeDir
}

// We cannot build from a single repo for multiple targets at once. So we limit parallelizm:
gradle.sharedServices.registerIfAbsent("lock", TaskLockService::class) { maxParallelUsages = 1 }

/// Builds a native library via ./configure && make and copies .so/.dylib/.dll to resources.
@CacheableTask
abstract class BuildMldsaTask : DefaultTask() {
    @get:ServiceReference("lock") abstract val lock: Property<TaskLockService>

    @get:Inject protected abstract val execOps: ExecOperations
    @get:Inject protected abstract val files: FileOperations

    /// Where the native library repo is checked out via GitClone. Must contain ./configure.
    /// Likely build/third-party/<name>/repository.
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val libraryDir: DirectoryProperty

    /// `os` string. Relevant for Windows target to rename .so to .dll, see below.
    @get:Input abstract val os: Property<String>

    /// A directory with C source code
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val cDir: DirectoryProperty

    /// Where gcc writes .so/.dylib
    @get:Internal abstract val buildDirProperty: DirectoryProperty

    /// MLDSA level, such as 44, or 65, or 87.
    @get:Input abstract val level: Property<String>

    /// A CC (e.g. gcc, or x86_64-apple-darwin-gcc, etc.)
    @get:Input abstract val cc: Property<String>

    @get:Input abstract val ext: Property<String>

    /// Where the binary library to be written.
    /// Likely build/third-party/<name>/output/<os>-<arch>.
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    /// Path under the outputDir
    // Likely com/hedera/nativelib/<name>/<os>/<arch>/
    // The os/arch tuple must appear twice in both outputDir and outputPath,
    // because that's how Gradle wants it...
    @get:Input abstract val outputPath: Property<String>

    @TaskAction
    fun action() {
        var buildDir = buildDirProperty.get()
        files.mkdir(buildDir)

        val targetDir = outputDir.get().dir(outputPath.get())
        files.mkdir(targetDir)

        execOps.exec {
            val cmd =
                mutableListOf(
                    cc.get(),
                    "-O3",
                    "-std=c90",
                    "-fPIC",
                    "-fvisibility=hidden",
                    "-shared",
                    "-DMLD_CONFIG_PARAMETER_SET=${level.get()}",
                    "-DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH",
                    "-DMLD_CONFIG_USE_NATIVE_BACKEND_FIPS202",
                    "-DMLD_CONFIG_NAMESPACE_PREFIX=mldsa",
                    "-I${libraryDir.get().asFile.absolutePath}/mldsa",
                    "${cDir.get().asFile.absolutePath}/mldsa_native_wrapper.c",
                    "${libraryDir.get().asFile.absolutePath}/mldsa/mldsa_native_asm.S",
                    "-o",
                    "${buildDir.asFile.absolutePath}/mldsa${level.get()}.${ext.get()}",
                )

            if (cc.get().contains("mingw")) {
                // Cross-building for Windows on Linux.
                cmd.add("-Wl,-lbcrypt")
            }

            commandLine(cmd)
        }

        println("Copy * from $buildDir/ to $targetDir/")
        files.mkdir(targetDir)
        files.sync {
            from(buildDir)
            into(targetDir)

            // include(filename)

            eachFile { println("   Copying: $displayName") }

            // mingw ends up writing a .dll binary into a .so file, so we rename it.
            // Note that the binary itself is an actual, MZ-prefixed Window dynamic library.
            rename { name -> if (os.get() == "windows") name.replace(".so", ".dll") else name }
        }
        println("Finished copying files.")

        // The output dir w/o the os/arch/ path to print everything we have so far:
        val resourcesDir = outputDir.get().file("..").asFile.absolutePath
        println("Destination listing so far: $resourcesDir")
        execOps.exec { commandLine("find", resourcesDir, "-type", "f", "-exec", "ls", "-l", "{}", "+") }
        println("-----")
    }
}

/// A descriptor for a native target
data class NativeTarget(val os: String, val arch: String, val cc: String) {}

val hostOperatingSystem =
    System.getProperty("os.name").lowercase().let {
        if (it.contains("windows")) {
            "windows"
        } else if (it.contains("mac")) {
            "darwin"
        } else {
            "linux"
        }
    }
val hostArchitecture =
    System.getProperty("os.arch").let {
        if (it.contains("x86_64")) {
            "amd64"
        } else if (it.contains("aarch64")) {
            "arm64"
        } else {
            // There's "386" and "armv6l" at https://go.dev/dl/ .
            it
        }
    }

val targets =
    providers
        .environmentVariable("HIERO_NATIVE_TARGETS")
        .map { targetsString ->
            targetsString
                .split(";")
                .map { targetDef ->
                    val targetDefParts = targetDef.split(",")
                    val osArch = targetDefParts[0].split("-")
                    NativeTarget(
                        osArch[0],
                        osArch[1],
                        if (targetDefParts.size > 1) (targetDefParts[1] + "-gcc") else "gcc",
                    )
                }
                .toList()
        }
        .orElse(listOf(NativeTarget(hostOperatingSystem, hostArchitecture, "gcc")))
        .get()

targets.forEach { target ->
    // We only use MLDSA-44 and -87, so we don't build the -65.
    listOf("44", "87").forEach { lev ->
        val name = "buildMldsa${lev}Native" + target.os.capitalized() + target.arch.capitalized()
        val task =
            tasks.register<BuildMldsaTask>(name) {
                libraryDir =
                    tasks.named<GitClone>("cloneMldsaNative").flatMap { it.localCloneDirectory }
                os = target.os
                cDir = cCodeDir
                buildDirProperty = libBuildDir.get().dir("mlsda${lev}/${target.os}-${target.arch}")
                level = lev
                cc = target.cc
                outputDir = libOutputDir.get().dir("mlsda${lev}/${target.os}-${target.arch}")
                outputPath = "com/hedera/nativelib/mldsa${lev}/${target.os}/${target.arch}"
                ext =
                    when (hostOperatingSystem) {
                        "darwin" -> "dylib"
                        "windows" -> "dll"
                        else -> "so"
                    }
            }

        // Include all built native libraries into the .jar and mark them as resources for tests to
        // use:
        sourceSets["main"].resources.srcDir(task)
    }
}
