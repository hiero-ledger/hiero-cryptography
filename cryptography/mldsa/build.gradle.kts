// SPDX-License-Identifier: Apache-2.0
import java.io.File
import org.gradle.api.internal.file.FileOperations
import org.gradle.internal.extensions.stdlib.capitalized
import org.gradle.kotlin.dsl.named
import org.gradle.kotlin.dsl.register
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

val mldsaNativeDir = layout.buildDirectory.dir("mldsa-native")
val cCodeDir = layout.projectDirectory.dir("src/main/c")
val libBuildDir = layout.buildDirectory.dir("mldsa-native-output")
val libOutputDir = layout.buildDirectory.dir("mldsa-native-resources")

tasks.register<GitClone>("cloneMldsaNative") {
    url = "https://github.com/pq-code-package/mldsa-native.git"
    // The commit hash corresponding to the v2.1.0 tag as of 2026-12-14:
    tag = "c9999d77599a9f0f0281ad745ad59a83f177b22c"
    localCloneDirectory = mldsaNativeDir
}

/// Builds a native library via ./configure && make and copies .so/.dylib/.dll to resources.
@CacheableTask
abstract class BuildMldsaTask : DefaultTask() {
    @get:Inject protected abstract val execOps: ExecOperations
    @get:Inject protected abstract val files: FileOperations

    /// Where the native library repo is checked out via GitClone. Must contain ./configure.
    /// Likely build/third-party/<name>/repository.
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val libraryDir: DirectoryProperty

    /// `os` string. Relevant for Windows target to rename .so to .dll, see below.
    @get:Input abstract val os: Property<String>

    /// A directory with our C source code
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val cDir: DirectoryProperty

    /// Where gcc writes .so/.dylib
    @get:Internal abstract val buildDirProperty: DirectoryProperty

    /// MLDSA level, such as 44, or 65, or 87.
    @get:Input abstract val level: Property<String>

    /// AVX level, such as "", or "avx2", or "avx512".
    @get:Input abstract val avx: Property<String>

    /// Library name with a level suffix, and optional avx suffix
    @get:Input abstract val libname: Property<String>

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
                    "${buildDir.asFile.absolutePath}/${libname.get()}.${ext.get()}",
                )

            if (cc.get().contains("mingw")) {
                // Cross-building for Windows on Linux.
                cmd.add("-Wl,-lbcrypt")
            }

            if (avx.get().contains("avx")) {
                cmd.addAll(listOf("-mavx2", "-mbmi2", "-mpopcnt"))
            }
            if (avx.get().contains("avx512")) {
                cmd.addAll(listOf("-mavx512f", "-mavx512vl", "-mavx512dq"))
            }

            commandLine(cmd)
        }

        val targetDir = outputDir.get().dir(outputPath.get())
        files.mkdir(targetDir)
        println("Copy * from $buildDir/ to $targetDir/")
        files.sync {
            from(buildDir)
            into(targetDir)

            eachFile { println("   Copying: $displayName") }

            // mingw ends up writing a .dll binary into a .so file, so we rename it.
            // Note that the binary itself is an actual, MZ-prefixed Window dynamic library.
            rename { name -> if (os.get() == "windows") name.replace(".so", ".dll") else name }
        }
        println("Finished copying files.")

        // The output dir w/o the os/arch/ path to print everything we have so far:
        val resourcesDir = outputDir.get().file("..").asFile.absolutePath
        println("Destination listing so far: $resourcesDir")
        execOps.exec {
            commandLine("find", resourcesDir, "-type", "f", "-exec", "ls", "-l", "{}", "+")
        }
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
    listOf("44", "65", "87").forEach { lev ->
        when (target.arch) {
            "amd64" -> listOf("", "avx2", "avx512")
            else -> listOf("")
        }.forEach { avxLevel ->
            val name =
                "buildMldsa${lev}${avxLevel}" + target.os.capitalized() + target.arch.capitalized()
            val libfilename = "mldsa${lev}${avxLevel}"
            val task =
                tasks.register<BuildMldsaTask>(name) {
                    libraryDir =
                        tasks.named<GitClone>("cloneMldsaNative").flatMap { it.localCloneDirectory }
                    os = target.os
                    cDir = cCodeDir
                    buildDirProperty =
                        libBuildDir.get().dir("${libfilename}/${target.os}-${target.arch}")
                    level = lev
                    avx = avxLevel
                    libname = libfilename
                    cc = target.cc
                    outputDir = libOutputDir.get().dir("${libfilename}/${target.os}-${target.arch}")
                    outputPath = "com/hedera/nativelib/${libfilename}/${target.os}/${target.arch}"
                    ext =
                        when (target.os) {
                            "darwin" -> "dylib"
                            "windows" -> "dll"
                            else -> "so"
                        }
                }

            // Include all built native libraries into the .jar and mark them as resources for tests
            // to
            // use:
            sourceSets["main"].resources.srcDir(task)
        }
    }
}

fun isAvx2Supported(): Boolean {
    return try {
        when (hostOperatingSystem) {
            "linux" -> {
                File("/proc/cpuinfo")
                    .takeIf { it.exists() }
                    ?.readText()
                    ?.contains(Regex("""\bavx2\b""")) == true
            }
            "darwin" -> {
                val proc = providers.exec {
                    commandLine("sysctl", "-n", "machdep.cpu.leaf7_features")
                    isIgnoreExitValue = true
                }
                if (proc.result.get().exitValue == 0) {
                    val output = proc.standardOutput.asText.get()
                    output.contains("AVX2", ignoreCase = true)
                } else {
                    false
                }
            }
            "windows" -> {
                // Uses PowerShell + P/Invoke to call IsProcessorFeaturePresent(40)
                // [PF_AVX2_INSTRUCTIONS_AVAILABLE]
                val psCommand =
                    """
                    Add-Type -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool IsProcessorFeaturePresent(int ProcessorFeature);' -Name Win32 -Namespace Native;
                    [Native.Win32]::IsProcessorFeaturePresent(40)
                    """
                        .trimIndent()
                val proc = providers.exec {
                    commandLine("powershell", "-NoProfile", "-Command", psCommand)
                    isIgnoreExitValue = true
                }
                if (proc.result.get().exitValue == 0) {
                    val output = proc.standardOutput.asText.get()
                    output.trim().equals("True", ignoreCase = true)
                } else {
                    false
                }
            }
            else -> false
        }
    } catch (e: Exception) {
        logger.warn("Failed to detect AVX2 support: ${e.message}")
        false
    }
}

fun isAvx512Supported(): Boolean {
    return try {
        when (hostOperatingSystem) {
            "linux" -> {
                File("/proc/cpuinfo").takeIf { it.exists() }?.readText()?.contains("avx512f") ==
                    true
            }
            "darwin" -> {
                val proc = providers.exec {
                    commandLine("sysctl", "-n", "hw.optional.avx512f")
                    isIgnoreExitValue = true
                }
                if (proc.result.get().exitValue == 0) {
                    val output = proc.standardOutput.asText.get()
                    output.trim() == "1"
                } else {
                    false
                }
            }
            "windows" -> {
                // Uses PowerShell + P/Invoke to call IsProcessorFeaturePresent(41)
                // [PF_AVX512F_INSTRUCTIONS_AVAILABLE]
                val psCommand =
                    """
                    Add-Type -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool IsProcessorFeaturePresent(int ProcessorFeature);' -Name Win32 -Namespace Native;
                    [Native.Win32]::IsProcessorFeaturePresent(41)
                    """
                        .trimIndent()
                val proc = providers.exec {
                    commandLine("powershell", "-NoProfile", "-Command", psCommand)
                    isIgnoreExitValue = true
                }
                if (proc.result.get().exitValue == 0) {
                    val output = proc.standardOutput.asText.get()
                    output.trim().equals("True", ignoreCase = true)
                } else {
                    false
                }
            }
            else -> false
        }
    } catch (e: Exception) {
        logger.warn("Failed to detect AVX512 support: ${e.message}")
        false
    }
}

val avx512Supported = isAvx512Supported()
val avx2Supported = isAvx2Supported()

if (avx512Supported) {
    // By default, tests will load the avx512 library, so test with avx2 as well:
    tasks.register<Test>("testAvx2") {
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath

        systemProperty("com.hiero.cryptography.mldsa.avx.max", "avx2")

        useJUnitPlatform()

        // Ensure this runs after the standard unit tests
        shouldRunAfter(tasks.test)
    }
}

if (avx2Supported || avx512Supported) {
    // By default, tests will load the avx512 and/or avx2 library.
    // If avx512 is supported, above we already added testAvx2.
    // Here we're testing w/o avx:
    tasks.register<Test>("testNoAvx") {
        testClassesDirs = sourceSets["test"].output.classesDirs
        classpath = sourceSets["test"].runtimeClasspath

        systemProperty("com.hiero.cryptography.mldsa.avx.max", "none")

        useJUnitPlatform()

        // Ensure this runs after the standard unit tests
        shouldRunAfter(tasks.test)
    }
}
