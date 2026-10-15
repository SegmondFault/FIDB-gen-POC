import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from fidb_poc.adapters import (
    AdapterError,
    build_commands,
    build_environment,
    detect_project,
    linked_output_command,
    prepare_build_workspace,
)
from fidb_poc.config import Library, Route, Treatment


def library() -> Library:
    return Library(
        name="example",
        version="1",
        url="https://example.invalid/example.tar.gz",
        sha256="a" * 64,
        source_directory="example-1",
        project_markers=("example.h", "configure"),
        allowed_build_systems=("autoconf", "make"),
        preferred_build_system="autoconf",
        static_archives=("libexample.a",),
    )


def route() -> Route:
    return Route(
        id="linux-x86_64-gnu-gcc",
        target_os="linux",
        architecture="x86_64",
        binary_format="ELF",
        compiler_family="gcc",
        compiler=("/usr/bin/gcc",),
        archiver=("/usr/bin/ar",),
        ranlib=("/usr/bin/ranlib",),
        compiler_flags=("-O2", "-fPIC", "-fno-lto", "-fno-omit-frame-pointer"),
        object_file_markers=("ELF",),
        linked_suffix=".so",
        linked_file_markers=("ELF", "shared object"),
        ghidra_language="x86:LE:64:default",
    )


class AdapterTests(unittest.TestCase):
    def test_detection_uses_files_not_library_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "example.h").write_text("", encoding="utf-8")
            (root / "configure").write_text("", encoding="utf-8")
            (root / "Makefile").write_text("", encoding="utf-8")
            (root / "implementation.c").write_text("", encoding="utf-8")
            detected = detect_project(library(), root)
            self.assertEqual(detected.build_system, "autoconf")
            self.assertEqual(detected.languages, ("C",))
            self.assertIn("configure", detected.evidence)

    def test_detection_fails_when_source_identity_marker_is_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "configure").write_text("", encoding="utf-8")
            with self.assertRaisesRegex(AdapterError, "source identity check failed"):
                detect_project(library(), root)

    def test_specialized_detection_requires_every_adapter_marker(self):
        specialized = replace(
            library(),
            project_markers=("configure", "sqlite3.c", "sqlite3.h"),
            allowed_build_systems=("autoconf", "sqlite-autoconf"),
            preferred_build_system="sqlite-autoconf",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("configure", "sqlite3.c", "sqlite3.h"):
                (root / name).write_text("", encoding="utf-8")

            detected = detect_project(specialized, root)

        self.assertEqual(detected.build_system, "sqlite-autoconf")
        self.assertIn("sqlite3.c", detected.evidence)

    def test_adapter_emits_fixed_command_shape(self):
        commands = build_commands(
            "autoconf", route=route(), compiler_flags=("-O0",), jobs=4
        )
        self.assertEqual(commands[0], ("sh", "configure", "--static"))
        self.assertEqual(
            commands[1],
            (
                "make",
                "-j4",
                "libz.a",
                "AR=/usr/bin/ar",
                "ARFLAGS=rc",
                "RANLIB=/usr/bin/ranlib",
            ),
        )

    def test_make_adapter_emits_fixed_command_shape(self):
        commands = build_commands(
            "make",
            route=route(),
            compiler_flags=("-O2", "-fPIC", "-fno-lto"),
            jobs=3,
        )
        self.assertEqual(
            commands,
            (
                (
                    "make",
                    "-j3",
                    "libbz2.a",
                    "CC=/usr/bin/gcc",
                    (
                        "CFLAGS=-Wall -Winline -D_FILE_OFFSET_BITS=64 "
                        "-O2 -fPIC -fno-lto"
                    ),
                    "AR=/usr/bin/ar",
                    "RANLIB=/usr/bin/ranlib",
                ),
            ),
        )

    def test_openssl_adapter_selects_reviewed_target_and_static_libraries(self):
        commands = build_commands(
            "openssl-configure", route=route(), compiler_flags=("-O2",), jobs=8
        )

        self.assertEqual(
            commands[0],
            (
                "perl",
                "Configure",
                "linux-x86_64",
                "no-shared",
                "no-tests",
                "no-docs",
                "no-module",
            ),
        )
        self.assertEqual(commands[1], ("make", "-j8", "build_libs"))

    def test_openssl_android_adapter_pins_abi_api_and_ndk_environment(self):
        ndk_root = Path("/reviewed/android-ndk-r29")
        compiler = (
            str(
                ndk_root
                / "toolchains/llvm/prebuilt/linux-x86_64/bin"
                / "aarch64-linux-android21-clang"
            ),
        )
        android = replace(
            route(),
            id="android-arm64-ndk-r29-clang-api21",
            target_os="android",
            architecture="aarch64",
            compiler=compiler,
        )

        commands = build_commands(
            "openssl-configure", route=android, compiler_flags=("-O2",), jobs=8
        )
        environment = build_environment(
            "openssl-configure", route=android, compiler_flags=("-O2",)
        )

        self.assertEqual(commands[0][2], "android-arm64")
        self.assertIn("-D__ANDROID_API__=21", commands[0])
        self.assertEqual(environment["ANDROID_NDK_ROOT"], str(ndk_root))
        self.assertTrue(
            environment["PATH"].startswith(f"{compiler[0].rsplit('/', 1)[0]}:")
        )

    def test_specialized_autoconf_adapter_pins_host_options_and_target(self):
        commands = build_commands(
            "nghttp2-autoconf", route=route(), compiler_flags=("-O2",), jobs=7
        )

        self.assertEqual(
            commands[0],
            (
                "sh",
                "configure",
                "--host=x86_64-linux-gnu",
                "--disable-shared",
                "--enable-static",
                "--disable-app",
                "--disable-examples",
                "--disable-hpack-tools",
                "--disable-failmalloc",
            ),
        )
        self.assertEqual(commands[1], ("make", "-j7", "-C", "lib", "libnghttp2.la"))

    def test_gettext_uses_adjacent_cxx_driver_for_configure_probes(self):
        environment = build_environment(
            "gettext-autoconf", route=route(), compiler_flags=("-O2",)
        )

        self.assertEqual(environment["CXX"], "/usr/bin/g++")

    def test_gmp_cross_build_uses_a_native_host_generator_compiler(self):
        windows = replace(route(), target_os="windows")

        environment = build_environment(
            "gmp-autoconf", route=windows, compiler_flags=("-O2",)
        )

        self.assertEqual(environment["CC_FOR_BUILD"], "/usr/bin/cc")
        self.assertEqual(environment["CC"], "/usr/bin/gcc")

    def test_windows_builds_use_the_pinned_toolchain_runtime_under_wine(self):
        toolchain_root = Path("/reviewed/llvm-mingw")
        windows = replace(
            route(),
            id="windows-x86-64-llvm-mingw-clang-15",
            target_os="windows",
            compiler=(str(toolchain_root / "bin/x86_64-w64-mingw32-clang"),),
        )

        environment = build_environment(
            "magickcore-autoconf",
            route=windows,
            compiler_flags=("-O2", "-fstack-protector-strong"),
        )

        self.assertEqual(
            environment["WINEPATH"],
            str(toolchain_root / "x86_64-w64-mingw32/bin"),
        )

    def test_specialized_autoconf_adapter_maps_android_host(self):
        ndk_root = Path("/reviewed/android-ndk-r29")
        android = replace(
            route(),
            target_os="android",
            architecture="arm",
            compiler=(
                str(
                    ndk_root
                    / "toolchains/llvm/prebuilt/linux-x86_64/bin"
                    / "armv7a-linux-androideabi21-clang"
                ),
            ),
        )

        commands = build_commands(
            "sqlite-autoconf", route=android, compiler_flags=("-O2",), jobs=2
        )
        environment = build_environment(
            "sqlite-autoconf", route=android, compiler_flags=("-O2",)
        )

        self.assertIn("--host=arm-linux-androideabi", commands[0])
        self.assertEqual(environment["ANDROID_NDK_ROOT"], str(ndk_root))

        libedit_environment = build_environment(
            "libedit-autoconf", route=android, compiler_flags=("-O2",)
        )
        self.assertEqual(
            libedit_environment["CFLAGS"],
            "-O2 -D__STDC_ISO_10646__=201103L -DNBBY=8",
        )

    def test_freetype_adapter_disables_unpinned_optional_dependencies(self):
        commands = build_commands(
            "freetype-autoconf", route=route(), compiler_flags=("-Os",), jobs=6
        )

        self.assertIn("--with-zlib=no", commands[0])
        self.assertIn("--with-harfbuzz=no", commands[0])
        self.assertEqual(commands[1], ("make", "-j6", "all"))

    def test_freetype_windows_build_uses_native_host_generator(self):
        windows = replace(route(), target_os="windows")

        commands = build_commands(
            "freetype-autoconf",
            route=windows,
            compiler_flags=("-O2", "-fstack-protector-strong"),
            jobs=6,
        )

        self.assertEqual(
            commands[1],
            (
                "make",
                "-j6",
                "all",
                "CCexe=/usr/bin/cc",
                "CCexe_CFLAGS=",
                "CCexe_LDFLAGS=",
                "E_BUILD=",
            ),
        )

    def test_libltdl_adapter_builds_only_the_installable_static_library(self):
        commands = build_commands(
            "libltdl-autoconf", route=route(), compiler_flags=("-O2",), jobs=5
        )

        self.assertIn("--disable-shared", commands[0])
        self.assertIn("--enable-ltdl-install", commands[0])
        self.assertEqual(commands[1], ("make", "-j5", "libltdl/libltdl.la"))

    def test_libxcb_adapter_builds_pinned_core_library_dependency_chain(self):
        source_root = Path("/work/libxcb").resolve()

        commands = build_commands(
            "libxcb-autoconf",
            route=route(),
            compiler_flags=("-O2", "-fPIC"),
            jobs=5,
            source_root=source_root,
        )

        command_text = [" ".join(command) for command in commands]
        self.assertTrue(
            any("xorgproto-2024.1/configure" in row for row in command_text)
        )
        self.assertTrue(
            any("xcb-proto-1.17.0/configure" in row for row in command_text)
        )
        self.assertTrue(any("libxau-1.0.12/configure" in row for row in command_text))
        main_configure = command_text[-3]
        self.assertIn("PKG_CONFIG_PATH=", main_configure)
        self.assertIn("--disable-composite", main_configure)
        self.assertIn("--disable-xvmc", main_configure)
        self.assertEqual(commands[-2][-3:], ("xproto.c", "bigreq.c", "xc_misc.c"))
        self.assertEqual(commands[-1], ("make", "-j5", "-C", "src", "libxcb.la"))

    def test_libx11_adapter_builds_pinned_xcb_and_xtrans_dependency_chain(self):
        source_root = Path("/work/libx11").resolve()

        commands = build_commands(
            "libx11-autoconf",
            route=route(),
            compiler_flags=("-O2", "-fPIC"),
            jobs=5,
            source_root=source_root,
        )

        command_text = [" ".join(command) for command in commands]
        self.assertTrue(any("xtrans-1.6.0/configure" in row for row in command_text))
        self.assertTrue(any("libxcb-1.17.0/configure" in row for row in command_text))
        self.assertIn("PKG_CONFIG_PATH=", command_text[-4])
        self.assertIn("--disable-specs", commands[-4])
        self.assertEqual(commands[-3], ("make", "-C", "src", "ks_tables.h"))
        self.assertEqual(commands[-2], ("make", "-j5", "-C", "modules", "all"))
        self.assertEqual(commands[-1], ("make", "-j5", "-C", "src", "all"))

    def test_libiconv_adapter_is_static_and_builds_bundled_charset(self):
        commands = build_commands(
            "libiconv-autoconf", route=route(), compiler_flags=("-O2",), jobs=5
        )

        self.assertIn("--disable-shared", commands[0])
        self.assertIn("--disable-nls", commands[0])
        self.assertEqual(commands[1], ("make", "-j5", "all"))
        self.assertEqual(commands[2], ("cmake", "-E", "remove", "lib/libcharset.a"))

    def test_libunistring_adapter_builds_generated_headers_before_archive(self):
        commands = build_commands(
            "libunistring-autoconf",
            route=route(),
            compiler_flags=("-O2",),
            jobs=5,
        )

        self.assertEqual(commands[1], ("make", "-j5", "-C", "lib", "all"))

    def test_libtiff_adapter_disables_external_codec_dependencies(self):
        commands = build_commands(
            "libtiff-autoconf", route=route(), compiler_flags=("-O2",), jobs=5
        )

        self.assertIn("--disable-zlib", commands[0])
        self.assertIn("--disable-jpeg", commands[0])
        self.assertIn("--disable-zstd", commands[0])
        self.assertEqual(commands[1], ("make", "-j5", "-C", "libtiff", "libtiff.la"))

    def test_new_autoconf_adapters_are_static_and_dependency_bounded(self):
        libffi = build_commands(
            "libffi-autoconf", route=route(), compiler_flags=("-O2",), jobs=4
        )
        libxml2 = build_commands(
            "libxml2-autoconf", route=route(), compiler_flags=("-Os",), jobs=3
        )

        self.assertIn("--disable-multi-os-directory", libffi[0])
        self.assertEqual(libffi[1], ("make", "-j4", "all"))
        self.assertIn("--without-iconv", libxml2[0])
        self.assertIn("--without-icu", libxml2[0])
        self.assertIn("--without-zlib", libxml2[0])
        self.assertEqual(libxml2[1], ("make", "-j3", "libxml2.la"))

    def test_new_cmake_adapters_select_only_static_library_targets(self):
        libuv = build_commands(
            "libuv-cmake", route=route(), compiler_flags=("-O2",), jobs=4
        )
        openjpeg = build_commands(
            "openjpeg-cmake", route=route(), compiler_flags=("-O2",), jobs=4
        )
        opus = build_commands(
            "opus-cmake", route=route(), compiler_flags=("-O2",), jobs=4
        )

        self.assertIn("-DLIBUV_BUILD_SHARED=OFF", libuv[0])
        self.assertEqual(libuv[1][-1], "uv_a")
        self.assertIn("-DBUILD_CODEC=OFF", openjpeg[0])
        self.assertEqual(openjpeg[1][-1], "openjp2")
        self.assertIn("-DOPUS_STACK_PROTECTOR=OFF", opus[0])
        self.assertEqual(opus[1][-1], "opus")

    def test_libyaml_adapter_builds_only_the_static_library(self):
        commands = build_commands(
            "libyaml-cmake", route=route(), compiler_flags=("-O2",), jobs=4
        )

        self.assertIn("-DBUILD_SHARED_LIBS=OFF", commands[0])
        self.assertIn("-DBUILD_TESTING=OFF", commands[0])
        self.assertIn("-DCMAKE_POLICY_VERSION_MINIMUM=3.5", commands[0])
        self.assertEqual(commands[1][-1], "yaml")

    def test_ijg_libjpeg_adapter_builds_only_the_static_library(self):
        commands = build_commands(
            "libjpeg-autoconf", route=route(), compiler_flags=("-O2",), jobs=4
        )

        self.assertIn("--disable-shared", commands[0])
        self.assertIn("--enable-static", commands[0])
        self.assertEqual(commands[1], ("make", "-j4", "libjpeg.la"))

    def test_qtbase_adapter_is_native_compatible_qtcore_only(self):
        commands = build_commands(
            "qtbase-cmake",
            route=route(),
            compiler_flags=("-O2", "-fPIC"),
            jobs=4,
            source_root=Path("/work/qtbase").resolve(),
        )

        self.assertIn("-DQT_BUILD_SUBMODULES=Core", commands[0])
        self.assertIn("-DQT_BUILD_TESTS=OFF", commands[0])
        self.assertIn("-DFEATURE_force_bundled_libs=ON", commands[0])
        self.assertIn("-DINPUT_doubleconversion=qt", commands[0])
        self.assertIn("-DFEATURE_zstd=OFF", commands[0])
        self.assertNotIn("-DCMAKE_SYSTEM_NAME=Linux", commands[0])
        self.assertEqual(commands[1][-1], "Core")
        with self.assertRaisesRegex(AdapterError, "Linux x86-64"):
            build_commands(
                "qtbase-cmake",
                route=replace(route(), architecture="aarch64"),
                compiler_flags=("-O2",),
                jobs=4,
                source_root=Path("/work/qtbase").resolve(),
            )

    def test_pango_adapter_uses_only_pinned_minimal_subprojects(self):
        source_root = Path("/work/pango").resolve()
        commands = build_commands(
            "pango-meson",
            route=replace(route(), target_os="windows"),
            compiler_flags=("-O2", "-fPIC"),
            jobs=4,
            source_root=source_root,
        )
        text = [" ".join(command) for command in commands]

        self.assertTrue(any("fidb-inputs/glib-2.88.3" in row for row in text))
        self.assertTrue(any("fidb-inputs/harfbuzz-14.4.0" in row for row in text))
        self.assertTrue(any("fidb-inputs/fribidi-1.0.16" in row for row in text))
        self.assertIn("-Dfontconfig=disabled", commands[-2])
        self.assertIn("-Dcairo=disabled", commands[-2])
        self.assertIn("-Dbuild-testsuite=false", commands[-2])
        self.assertEqual(commands[-1][-1], "pango-1.0")

    def test_pango_workspace_removes_only_clang_23_incompatible_werror(self):
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary)
            meson_build = source_root / "meson.build"
            meson_build.write_text(
                "test_cflags = [\n"
                "    '-Werror=return-type',\n"
                "    '-Werror=unused-but-set-variable',\n"
                "]\n",
                encoding="utf-8",
            )

            prepare_build_workspace(
                "pango-meson",
                route=replace(route(), target_os="windows"),
                compiler_flags=("-O2",),
                source_root=source_root,
            )

            patched = meson_build.read_text(encoding="utf-8")
            self.assertNotIn("-Werror=unused-but-set-variable", patched)
            self.assertIn("-Werror=return-type", patched)
            self.assertTrue((source_root / "fidb-cross.ini").is_file())

    def test_poppler_adapter_builds_pinned_freetype_zlib_and_core_only(self):
        source_root = Path("/work/poppler").resolve()
        commands = build_commands(
            "poppler-cmake",
            route=route(),
            compiler_flags=("-O2", "-fPIC"),
            jobs=4,
            source_root=source_root,
        )

        text = [" ".join(command) for command in commands]
        self.assertTrue(any("freetype-2.14.3/configure" in row for row in text))
        self.assertTrue(any("zlib-1.3.1" in row for row in text))
        self.assertIn("-DFONT_CONFIGURATION=generic", commands[-2])
        self.assertIn("-DENABLE_LIBPNG=OFF", commands[-2])
        self.assertIn("-DCMAKE_DISABLE_FIND_PACKAGE_PNG=ON", commands[-2])
        self.assertIn("-DCMAKE_CXX_SCAN_FOR_MODULES=OFF", commands[-2])
        self.assertIn(
            "-DFREETYPE_LIBRARY=/work/poppler/fidb-deps/poppler-prefix/lib/libfreetype.a",
            commands[-2],
        )
        self.assertIn("-DENABLE_UTILS=OFF", commands[-2])
        self.assertEqual(commands[-1][-1], "poppler")

    def test_poppler_adapter_pins_unreliable_static_cross_probes(self):
        source_root = Path("/work/poppler").resolve()
        ndk_root = Path("/reviewed/android-ndk-r29")
        android32 = replace(
            route(),
            target_os="android",
            architecture="arm",
            compiler=(
                str(
                    ndk_root
                    / "toolchains/llvm/prebuilt/linux-x86_64/bin"
                    / "armv7a-linux-androideabi21-clang"
                ),
            ),
        )
        windows = replace(route(), target_os="windows")

        android_commands = build_commands(
            "poppler-cmake",
            route=android32,
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        windows_commands = build_commands(
            "poppler-cmake",
            route=windows,
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )

        self.assertIn("-DFONT_CONFIGURATION=android", android_commands[-2])
        self.assertIn("-DHAVE_FSEEK64=OFF", android_commands[-2])
        self.assertIn("-DFONT_CONFIGURATION=win32", windows_commands[-2])
        self.assertIn("-DHAVE_LOCALTIME_R=OFF", windows_commands[-2])
        self.assertIn("-DHAVE_TIMEGM=OFF", windows_commands[-2])

    def test_rank_21_30_standalone_adapters_are_library_only(self):
        magick = build_commands(
            "magickcore-autoconf", route=route(), compiler_flags=("-O2",), jobs=4
        )
        fmt = build_commands(
            "fmt-cmake", route=route(), compiler_flags=("-O2",), jobs=4
        )

        self.assertIn("--without-utilities", magick[0])
        self.assertIn("--without-fontconfig", magick[0])
        self.assertIn("--with-quantum-depth=16", magick[0])
        self.assertEqual(
            magick[1],
            ("make", "-j4", "MagickCore/libMagickCore-7.Q16HDRI.la"),
        )
        self.assertIn("-DFMT_DOC=OFF", fmt[0])
        self.assertIn("-DFMT_TEST=OFF", fmt[0])
        self.assertIn("-DFMT_OS=OFF", fmt[0])
        self.assertEqual(fmt[1][-1], "fmt")

    def test_fontconfig_adapter_builds_pinned_freetype_and_expat(self):
        source_root = Path("/work/fontconfig").resolve()
        commands = build_commands(
            "fontconfig-meson",
            route=route(),
            compiler_flags=("-O2", "-fPIC"),
            jobs=4,
            source_root=source_root,
        )
        text = [" ".join(command) for command in commands]

        self.assertTrue(any("gperf-3.3/configure" in row for row in text))
        self.assertTrue(any("CC=/usr/bin/cc" in row for row in text))
        self.assertTrue(any("freetype-2.14.3/configure" in row for row in text))
        self.assertTrue(any("expat-2.8.4/configure" in row for row in text))
        self.assertIn("gperf-host/bin:/usr/bin:/bin", text[-2])
        self.assertIn("PKG_CONFIG_PATH=", text[-2])
        self.assertIn("-Dxml-backend=expat", commands[-2])
        self.assertIn("-Dtools=disabled", commands[-2])
        self.assertEqual(commands[-1][-1], "fontconfig")

    def test_cairo_adapter_builds_only_pinned_pixman_and_core(self):
        source_root = Path("/work/cairo").resolve()
        commands = build_commands(
            "cairo-meson",
            route=route(),
            compiler_flags=("-O2", "-fPIC"),
            jobs=4,
            source_root=source_root,
        )

        self.assertIn(str(source_root / "fidb-inputs/pixman-0.46.4"), commands[1])
        self.assertIn("-Dtests=disabled", commands[1])
        self.assertIn("-Darm-simd=disabled", commands[1])
        self.assertIn("-Dneon=disabled", commands[1])
        self.assertIn("-Da64-neon=disabled", commands[1])
        self.assertEqual(commands[2][-1], "pixman-1")
        self.assertIn("PKG_CONFIG_PATH=", commands[4])
        self.assertIn("-Dpng=disabled", commands[4])
        self.assertIn("-Dfontconfig=disabled", commands[4])
        self.assertEqual(commands[5][-1], "cairo")

    def test_cairo_sh4_gcc12_os_uses_o2_only_for_pixman_dependency(self):
        source_root = Path("/work/cairo").resolve()
        sh4_gcc12 = replace(
            route(),
            id="linux-sh32-gcc-12",
            architecture="sh4",
        )
        commands = build_commands(
            "cairo-meson",
            route=sh4_gcc12,
            compiler_flags=("-fPIC", "-fno-lto", "-Os"),
            jobs=4,
            source_root=source_root,
        )

        self.assertIn("-Dc_args=-fPIC -fno-lto -O2", commands[1])
        self.assertNotIn("-Dc_args=-fPIC -fno-lto -O2", commands[4])

    def test_priority_autoconf_adapters_are_library_only_and_dependency_bounded(self):
        curl = build_commands(
            "curl-autoconf", route=route(), compiler_flags=("-O2",), jobs=6
        )
        ncurses = build_commands(
            "ncurses-autoconf", route=route(), compiler_flags=("-Os",), jobs=4
        )
        pcap = build_commands(
            "libpcap-autoconf", route=route(), compiler_flags=("-O0",), jobs=3
        )

        self.assertIn("--without-ssl", curl[0])
        self.assertIn("--without-zlib", curl[0])
        self.assertIn("--disable-ldap", curl[0])
        self.assertIn("--disable-ldaps", curl[0])
        self.assertEqual(curl[1], ("make", "-j6", "-C", "lib", "libcurl.la"))
        self.assertIn("--with-termlib", ncurses[0])
        self.assertEqual(ncurses[1], ("make", "-j4", "libs"))
        self.assertIn("--without-libnl", pcap[0])
        self.assertEqual(pcap[1], ("make", "-j3", "libpcap.a"))

    def test_curl_disables_ipv6_only_for_broken_clang_15_mingw_probe(self):
        windows = replace(
            route(),
            id="windows-x86-64-llvm-mingw-clang-15",
            target_os="windows",
            compiler_family="clang",
        )
        repaired = build_commands(
            "curl-autoconf", route=windows, compiler_flags=("-O2",), jobs=4
        )
        self.assertIn("--disable-ipv6", repaired[0])

        newer = replace(windows, id="windows-x86-64-llvm-mingw-clang-17")
        unaffected = build_commands(
            "curl-autoconf", route=newer, compiler_flags=("-O2",), jobs=4
        )
        self.assertNotIn("--disable-ipv6", unaffected[0])

    def test_priority_cmake_adapters_pin_inputs_and_static_targets(self):
        source_root = Path("/work/priority").resolve()
        opencl = build_commands(
            "opencl-loader-cmake",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        protobuf = build_commands(
            "protobuf-cmake",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        mbedtls = build_commands(
            "mbedtls-cmake",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        wolfssl = build_commands(
            "wolfssl-cmake",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )

        self.assertIn("-DOPENCL_ICD_LOADER_BUILD_SHARED_LIBS=OFF", opencl[0])
        self.assertIn("-DHAVE_SECURE_GETENV=OFF", opencl[0])
        self.assertIn("-DHAVE___SECURE_GETENV=OFF", opencl[0])
        self.assertIn(
            f"-DOPENCL_ICD_LOADER_HEADERS_DIR={source_root}/fidb-inputs/opencl-headers-2026.05.29",
            opencl[0],
        )
        self.assertIn(
            f"-DFETCHCONTENT_SOURCE_DIR_ABSL={source_root}/fidb-inputs/abseil-cpp-20250512.1",
            protobuf[0],
        )
        self.assertIn("-Dprotobuf_WITH_ZLIB=OFF", protobuf[0])
        self.assertEqual(protobuf[1][-1], "libprotobuf")
        self.assertEqual(mbedtls[1][-3:], ("tfpsacrypto", "mbedx509", "mbedtls"))
        self.assertIn("-DHAVE_GMTIME_R=OFF", wolfssl[0])

        windows_opencl = build_commands(
            "opencl-loader-cmake",
            route=replace(route(), target_os="windows"),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        self.assertEqual(
            windows_opencl[-1],
            (
                "cmake",
                "-E",
                "copy",
                "fidb-build/OpenCL.a",
                "fidb-build/libOpenCL.a",
            ),
        )

    def test_priority_specialist_adapters_are_bounded_and_reproducible(self):
        source_root = Path("/work/priority").resolve()
        krb5 = build_commands(
            "krb5-autoconf",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        comerr = build_commands(
            "e2fsprogs-comerr-autoconf",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        libedit = build_commands(
            "libedit-autoconf",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        libssh2 = build_commands(
            "libssh2-autoconf",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        musl = build_commands(
            "musl-cross",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )
        perl = build_commands(
            "perl-native",
            route=route(),
            compiler_flags=("-O2",),
            jobs=4,
            source_root=source_root,
        )

        self.assertIn("--without-system-verto", krb5[1])
        self.assertEqual(krb5[-1][-1], "fidb-build/lib/libkrb5.a")
        self.assertIn("--disable-fuse2fs", comerr[0])
        self.assertEqual(comerr[-1][-1], "lib/libcom_err.a")
        self.assertIn("vi.h", libedit[-2])
        self.assertIn("-DWOLFSSL_OPENSSLEXTRA=yes", libssh2[0])
        self.assertIn("-DBUILD_SHARED_LIBS=OFF", libssh2[0])
        self.assertIn("-DHAVE_GMTIME_R=OFF", libssh2[0])
        self.assertEqual(musl[0][1], "./configure")
        self.assertIn("-Dlocincpth=/nonexistent", perl[0])

    def test_boringssl_adapter_uses_only_the_pinned_generator_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            (source_root / "err_data.c").write_text("generated", encoding="utf-8")
            (source_root / "src").mkdir()
            (source_root / "src/CMakeLists.txt").write_text(
                'set(C_CXX_FLAGS "-Werror -Wall")\n', encoding="utf-8"
            )
            prepare_build_workspace(
                "boringssl-cmake",
                route=route(),
                compiler_flags=("-O2",),
                source_root=source_root,
            )
            commands = build_commands(
                "boringssl-cmake",
                route=route(),
                compiler_flags=("-O2",),
                jobs=4,
                source_root=source_root,
            )
            shim = (source_root / "fidb-boringssl-go").read_text()
            gtest_placeholder = (
                source_root / "src/third_party/googletest/src/gtest-all.cc"
            ).read_text()
            warning_policy = (source_root / "src/CMakeLists.txt").read_text()

        self.assertEqual(commands[0][1:3], ("-S", "src"))
        self.assertIn(f"-DGO_EXECUTABLE={source_root}/fidb-boringssl-go", commands[0])
        self.assertEqual(commands[1][-2:], ("crypto", "ssl"))
        self.assertIn("err_data_generate.go", shim)
        self.assertIn("target is not built", gtest_placeholder)
        self.assertEqual(warning_policy, 'set(C_CXX_FLAGS "-Wall")\n')

    def test_libedit_workspace_disables_unavailable_android_user_enumeration(self):
        source = """char *
username_completion_function(const char *text, int state)
{
\tstruct passwd *pass = NULL;
\treturn strdup(pass->pw_name);
}


/*
 * el-compatible wrapper to send TSTP on ^Z
 */
"""
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            (source_root / "src").mkdir()
            readline = source_root / "src/readline.c"
            readline.write_text(source, encoding="utf-8")

            prepare_build_workspace(
                "libedit-autoconf",
                route=route(),
                compiler_flags=("-O2",),
                source_root=source_root,
            )
            patched = readline.read_text(encoding="utf-8")

        self.assertIn("#if defined(__ANDROID__)", patched)
        self.assertIn("return NULL;", patched)
        self.assertIn("#endif", patched)

    def test_harfbuzz_cmake_adapter_pins_compilers_and_library_targets(self):
        commands = build_commands(
            "harfbuzz-cmake",
            route=route(),
            compiler_flags=("-O0", "-fPIC"),
            jobs=8,
        )
        environment = build_environment(
            "harfbuzz-cmake", route=route(), compiler_flags=("-O0", "-fPIC")
        )

        self.assertIn("-DCMAKE_SYSTEM_NAME=Linux", commands[0])
        self.assertIn("-DCMAKE_C_COMPILER=/usr/bin/gcc", commands[0])
        self.assertIn("-DCMAKE_CXX_COMPILER=/usr/bin/g++", commands[0])
        self.assertIn("-DCMAKE_CXX_FLAGS=-O0 -fPIC", commands[0])
        self.assertIn("-DCMAKE_DISABLE_FIND_PACKAGE_PNG=ON", commands[0])
        self.assertIn("-DCMAKE_DISABLE_FIND_PACKAGE_ZLIB=ON", commands[0])
        self.assertIn("-DHB_BUILD_GPU_DEMO=OFF", commands[0])
        self.assertEqual(
            commands[1][0:7],
            (
                "cmake",
                "--build",
                "fidb-build",
                "--parallel",
                "8",
                "--target",
                "harfbuzz",
            ),
        )
        self.assertIn("harfbuzz-gpu", commands[1])
        self.assertEqual(environment["CXX"], "/usr/bin/g++")

    def test_harfbuzz_cmake_disables_false_mmap_probe_on_windows(self):
        windows = replace(route(), target_os="windows")

        commands = build_commands(
            "harfbuzz-cmake",
            route=windows,
            compiler_flags=("-O2",),
            jobs=4,
        )

        self.assertIn("-DHAVE_MMAP=OFF", commands[0])

    def test_cmake_adapter_maps_android_abi_without_host_execution(self):
        ndk_root = Path("/reviewed/android-ndk-r29")
        android = replace(
            route(),
            target_os="android",
            architecture="i686",
            compiler=(
                str(
                    ndk_root
                    / "toolchains/llvm/prebuilt/linux-x86_64/bin"
                    / "i686-linux-android21-clang"
                ),
            ),
        )

        commands = build_commands(
            "brotli-cmake", route=android, compiler_flags=("-O2",), jobs=4
        )

        self.assertIn("-DCMAKE_SYSTEM_NAME=Android", commands[0])
        self.assertIn("-DCMAKE_ANDROID_ARCH_ABI=x86", commands[0])
        self.assertNotIn("-DCMAKE_SYSTEM_PROCESSOR=i686", commands[0])
        self.assertIn("-DCMAKE_SYSTEM_VERSION=21", commands[0])
        self.assertIn("-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY", commands[0])

    def test_libjpeg_adapter_uses_reproducible_portable_static_shape(self):
        source_root = Path("/work/libjpeg-turbo").resolve()
        commands = build_commands(
            "libjpeg-turbo-cmake",
            route=route(),
            compiler_flags=("-O3",),
            jobs=3,
            source_root=source_root,
        )

        self.assertIn("-DENABLE_SHARED=OFF", commands[0])
        self.assertIn("-DWITH_SIMD=OFF", commands[0])
        self.assertIn("-DWITH_SYSTEM_ZLIB=OFF", commands[0])
        self.assertIn(f"-DCMAKE_INSTALL_PREFIX={source_root}/fidb-install", commands[0])
        self.assertEqual(commands[1][-2:], ("jpeg-static", "turbojpeg-static"))

    def test_libpng_adapter_builds_pinned_route_matched_zlib_first(self):
        source_root = Path("/work/libpng").resolve()

        commands = build_commands(
            "libpng-cmake",
            route=route(),
            compiler_flags=("-Os", "-fPIC"),
            jobs=5,
            source_root=source_root,
        )

        self.assertEqual(len(commands), 5)
        self.assertIn(
            f"-DCMAKE_INSTALL_PREFIX={source_root}/fidb-deps/zlib-install",
            commands[0],
        )
        self.assertIn("-DCMAKE_C_COMPILER=/usr/bin/gcc", commands[0])
        self.assertIn("-DCMAKE_C_FLAGS=-Os -fPIC", commands[0])
        self.assertEqual(
            commands[1][0:3],
            ("cmake", "--build", f"{source_root}/fidb-deps/zlib-build"),
        )
        self.assertEqual(commands[2][0:2], ("cmake", "--install"))
        self.assertIn(f"-DZLIB_ROOT={source_root}/fidb-deps/zlib-install", commands[3])
        self.assertEqual(commands[4][-2:], ("--target", "png_static"))

    def test_libpng_adapter_disables_vsx_for_generic_powerpc_route(self):
        powerpc = replace(route(), architecture="powerpc")
        commands = build_commands(
            "libpng-cmake",
            route=powerpc,
            compiler_flags=("-O2", "-fPIC"),
            jobs=4,
            source_root=Path("/work/libpng").resolve(),
        )

        self.assertIn("-DPNG_POWERPC_VSX=off", commands[3])

    def test_libpng_adapter_rejects_an_unbound_dependency_workspace(self):
        with self.assertRaisesRegex(AdapterError, "absolute source root"):
            build_commands(
                "libpng-cmake",
                route=route(),
                compiler_flags=("-O2",),
                jobs=4,
            )

    def test_glib_adapter_writes_target_machine_and_uses_offline_fallbacks(self):
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            prepare_build_workspace(
                "glib-meson",
                route=route(),
                compiler_flags=("-O3", "-fPIC"),
                source_root=source_root,
            )
            commands = build_commands(
                "glib-meson",
                route=route(),
                compiler_flags=("-O3", "-fPIC"),
                jobs=6,
                source_root=source_root,
            )
            cross_file = (source_root / "fidb-cross.ini").read_text()

        self.assertIn("c = ['/usr/bin/gcc']", cross_file)
        self.assertIn("cpp = ['/usr/bin/g++']", cross_file)
        self.assertIn("pkg-config = 'pkg-config'", cross_file)
        self.assertIn("system = 'linux'", cross_file)
        self.assertIn("cpu_family = 'x86_64'", cross_file)
        self.assertIn("needs_exe_wrapper = true", cross_file)
        self.assertIn("c_args = ['-O3', '-fPIC']", cross_file)
        self.assertIn("--wrap-mode=forcefallback", commands[0])
        self.assertIn("-Dtests=false", commands[0])
        self.assertEqual(
            commands[1][-4:],
            ("glib-2.0", "gmodule-2.0", "gobject-2.0", "gio-2.0"),
        )

    def test_glib_cross_file_preserves_target_endianness(self):
        big_endian = replace(route(), architecture="mips")
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            prepare_build_workspace(
                "glib-meson",
                route=big_endian,
                compiler_flags=("-O2",),
                source_root=source_root,
            )
            cross_file = (source_root / "fidb-cross.ini").read_text()

        self.assertIn("cpu_family = 'mips'", cross_file)
        self.assertIn("endian = 'big'", cross_file)

    def test_glib_android_builds_and_links_pinned_libiconv(self):
        android = replace(
            route(),
            id="android-arm32-ndk-r29-clang-api21",
            target_os="android",
            architecture="arm",
            compiler=("/opt/android/bin/armv7a-linux-androideabi21-clang",),
            archiver=("/opt/android/bin/llvm-ar",),
            ranlib=("/opt/android/bin/llvm-ranlib",),
        )
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            prepare_build_workspace(
                "glib-meson",
                route=android,
                compiler_flags=("-O2", "-fPIC"),
                source_root=source_root,
            )
            commands = build_commands(
                "glib-meson",
                route=android,
                compiler_flags=("-O2", "-fPIC"),
                jobs=4,
                source_root=source_root,
            )
            cross_file = (source_root / "fidb-cross.ini").read_text()

        self.assertEqual(len(commands), 6)
        self.assertIn("libiconv-1.19/configure", " ".join(commands[1]))
        self.assertIn("--host=arm-linux-androideabi", commands[1])
        self.assertIn("-I", cross_file)
        self.assertIn("libiconv-install/include", cross_file)
        self.assertIn("'-liconv'", cross_file)

    def test_glib_clang15_route_stubs_only_unavailable_uwp_enumerator(self):
        old_mingw = replace(
            route(),
            id="windows-x86-64-llvm-mingw-clang-15",
            target_os="windows",
        )
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            parser = source_root / "gio/gwin32packageparser.c"
            parser.parent.mkdir(parents=True)
            parser.write_text("upstream parser", encoding="utf-8")

            prepare_build_workspace(
                "glib-meson",
                route=old_mingw,
                compiler_flags=("-O2",),
                source_root=source_root,
            )
            patched = parser.read_text(encoding="utf-8")

        self.assertIn("G_IO_ERROR_NOT_SUPPORTED", patched)
        self.assertIn("g_win32_package_parser_enum_packages", patched)
        self.assertNotIn("windows.applicationmodel.core.h", patched)

    def test_gdk_pixbuf_adapter_uses_pinned_glib_fallback_and_core_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            prepare_build_workspace(
                "gdk-pixbuf-meson",
                route=route(),
                compiler_flags=("-O2", "-fPIC"),
                source_root=source_root,
            )
            commands = build_commands(
                "gdk-pixbuf-meson",
                route=route(),
                compiler_flags=("-O2", "-fPIC"),
                jobs=4,
                source_root=source_root,
            )
            cross_file = (source_root / "fidb-cross.ini").read_text()

        self.assertIn("glib-2.88.3", commands[0][3])
        self.assertIn("--wrap-mode=forcefallback", commands[1])
        self.assertIn("-Dbuiltin_loaders=none", commands[1])
        self.assertIn("-Dglib:tests=false", commands[1])
        self.assertEqual(commands[2][-1], "gdk_pixbuf-2.0")
        self.assertIn("glib-genmarshal = ['/usr/bin/python3'", cross_file)
        self.assertIn("glib-mkenums = ['/usr/bin/python3'", cross_file)

    def test_libdbus_adapter_is_static_library_only_and_dependency_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary).resolve()
            prepare_build_workspace(
                "libdbus-meson",
                route=route(),
                compiler_flags=("-O2", "-fPIC"),
                source_root=source_root,
            )
            commands = build_commands(
                "libdbus-meson",
                route=route(),
                compiler_flags=("-O2", "-fPIC"),
                jobs=4,
                source_root=source_root,
            )

        self.assertIn("--default-library=static", commands[0])
        self.assertIn("--wrap-mode=nodownload", commands[0])
        self.assertIn("-Dmessage_bus=false", commands[0])
        self.assertIn("-Dtools=false", commands[0])
        self.assertIn("-Dsystemd=disabled", commands[0])
        self.assertEqual(commands[1][-1], "dbus-1")

    def test_fixed_make_adapters_keep_treatment_flags_and_platform(self):
        windows = replace(route(), target_os="windows")

        lz4 = build_commands(
            "lz4-make", route=windows, compiler_flags=("-O0", "-fPIC"), jobs=4
        )
        zstd = build_commands(
            "zstd-make", route=windows, compiler_flags=("-Os",), jobs=3
        )

        self.assertIn("CFLAGS=-O0 -fPIC", lz4[0])
        self.assertIn("TARGET_OS=Windows_NT", lz4[0])
        self.assertIn("BUILD_DIR=obj/fidb", zstd[0])
        self.assertIn("obj/fidb/static/libzstd.a", zstd[0])
        self.assertIn("TARGET_SYSTEM=Windows_NT", zstd[0])

    def test_readline_windows_workaround_is_narrow_and_fixed(self):
        windows = replace(route(), target_os="windows")

        commands = build_commands(
            "readline-autoconf",
            route=windows,
            compiler_flags=("-O2", "-fno-lto"),
            jobs=4,
        )

        self.assertEqual(len(commands), 3)
        self.assertEqual(commands[1][0:3], ("make", "terminal.o", "rltty.o"))
        self.assertIn("-include windows.h", commands[1][3])
        self.assertIn("-Dwinsize=_CONSOLE_SCREEN_BUFFER_INFO", commands[1][3])
        self.assertEqual(commands[2], ("make", "-j4", "libreadline.a", "libhistory.a"))

    def test_link_adapter_materialises_archive_without_raw_recipe_commands(self):
        treatment = Treatment(
            id="linked_demo",
            factor="baseline",
            description="linked-output adapter fixture",
            remove_flags=(),
            append_flags=(),
            supported_routes=(),
            phase="link",
        )
        command = linked_output_command(
            route=route(),
            treatment=treatment,
            archives=(Path("/work/libexample.a"),),
            output=Path("/work/libexample.so"),
        )
        self.assertIn("-shared", command)
        self.assertIn("-nostdlib", command)
        self.assertIn("-Wl,--whole-archive", command)
        self.assertIn("/work/libexample.a", command)
        self.assertEqual(command[-2:], ("-o", "/work/libexample.so"))

    def test_link_adapter_rejects_routes_outside_the_linux_poc(self):
        treatment = Treatment(
            id="linked_demo",
            factor="baseline",
            description="linked-output adapter fixture",
            remove_flags=(),
            append_flags=(),
            supported_routes=(),
            phase="link",
        )
        unsupported = replace(route(), target_os="macos")
        with self.assertRaisesRegex(AdapterError, "ELF PoC"):
            linked_output_command(
                route=unsupported,
                treatment=treatment,
                archives=(Path("/work/libexample.a"),),
                output=Path("/work/libexample.dylib"),
            )


if __name__ == "__main__":
    unittest.main()
