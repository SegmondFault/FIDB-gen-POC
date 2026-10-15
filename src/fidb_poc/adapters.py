from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

from .config import Library, Route, Treatment


class AdapterError(RuntimeError):
    pass


@dataclass(frozen=True)
class Detection:
    build_system: str
    evidence: tuple[str, ...]
    languages: tuple[str, ...]
    project_markers: tuple[str, ...]


BUILD_MARKERS = {
    "openssl-configure": ("Configure",),
    "boringssl-cmake": ("src/CMakeLists.txt", "src/include/openssl/ssl.h"),
    "harfbuzz-cmake": ("CMakeLists.txt", "src/hb.h"),
    "fmt-cmake": ("CMakeLists.txt", "include/fmt/format.h"),
    "brotli-cmake": ("CMakeLists.txt", "c/include/brotli/encode.h"),
    "libjpeg-turbo-cmake": ("CMakeLists.txt", "src/jpeglib.h"),
    "libjpeg-autoconf": ("configure", "jpeglib.h", "jcapimin.c"),
    "qtbase-cmake": (
        "CMakeLists.txt",
        "src/corelib/global/qglobal.h",
        "src/corelib/text/qstring.cpp",
    ),
    "libyaml-cmake": ("CMakeLists.txt", "include/yaml.h", "src/api.c"),
    "poppler-cmake": ("CMakeLists.txt", "poppler/PDFDoc.h", "poppler/GlobalParams.cc"),
    "libpng-cmake": ("CMakeLists.txt", "png.h"),
    "glib-meson": ("meson.build", "glib/glib.h"),
    "gdk-pixbuf-meson": (
        "meson.build",
        "gdk-pixbuf/gdk-pixbuf.h",
        "gdk-pixbuf/gdk-pixbuf.c",
    ),
    "pango-meson": ("meson.build", "pango/pango.h", "pango/pango-layout.c"),
    "libdbus-meson": ("meson.build", "dbus/dbus.h"),
    "fontconfig-meson": ("meson.build", "fontconfig/fontconfig.h.in"),
    "cairo-meson": ("meson.build", "src/cairo.h"),
    "magickcore-autoconf": ("configure", "MagickCore/MagickCore.h"),
    "freetype-autoconf": ("configure", "include/freetype/freetype.h"),
    "libltdl-autoconf": ("configure", "libltdl/ltdl.c", "libltdl/ltdl.h"),
    "libxcb-autoconf": ("configure", "src/xcb.h", "src/xcb_conn.c"),
    "libx11-autoconf": ("configure", "include/X11/Xlib.h", "src/XlibInt.c"),
    "libiconv-autoconf": ("configure", "include/iconv.h.in", "lib/iconv.c"),
    "expat-autoconf": ("configure", "lib/expat.h"),
    "libunistring-autoconf": ("configure", "lib/unistr.in.h"),
    "libtiff-autoconf": ("configure", "libtiff/tiff.h"),
    "libffi-autoconf": ("configure", "include/ffi.h.in"),
    "libxml2-autoconf": ("configure", "include/libxml/parser.h"),
    "curl-autoconf": ("configure", "include/curl/curl.h"),
    "jansson-autoconf": ("configure", "src/jansson.h"),
    "ncurses-autoconf": ("configure", "include/curses.h.in"),
    "libmicrohttpd-autoconf": ("configure", "src/include/microhttpd.h"),
    "hwloc-autoconf": ("configure", "include/hwloc.h"),
    "libpcap-autoconf": ("configure", "pcap/pcap.h"),
    "krb5-autoconf": ("src/configure", "src/include/krb5.h"),
    "e2fsprogs-comerr-autoconf": ("configure", "lib/et/com_err.h"),
    "libedit-autoconf": ("configure", "src/histedit.h"),
    "libssh2-autoconf": ("configure", "include/libssh2.h"),
    "musl-cross": ("configure", "src/internal/libc.h"),
    "perl-native": ("Configure", "perl.h"),
    "scotch-cmake": ("CMakeLists.txt", "src/libscotch/CMakeLists.txt"),
    "opencl-loader-cmake": ("CMakeLists.txt", "loader/icd.c"),
    "protobuf-cmake": ("CMakeLists.txt", "src/google/protobuf/descriptor.h"),
    "mbedtls-cmake": ("CMakeLists.txt", "include/mbedtls/ssl.h"),
    "wolfssl-cmake": ("CMakeLists.txt", "wolfssl/ssl.h"),
    "libuv-cmake": ("CMakeLists.txt", "include/uv.h"),
    "openjpeg-cmake": ("CMakeLists.txt", "src/lib/openjp2/openjpeg.h"),
    "opus-cmake": ("CMakeLists.txt", "include/opus.h"),
    "sqlite-autoconf": ("configure", "sqlite3.c", "sqlite3.h"),
    "xz-autoconf": ("configure", "src/liblzma/api/lzma.h"),
    "pcre2-autoconf": ("configure", "src/pcre2.h.in"),
    "gettext-autoconf": ("configure", "gettext-runtime/intl/libgnuintl.in.h"),
    "nghttp2-autoconf": (
        "configure",
        "lib/includes/nghttp2/nghttp2.h",
    ),
    "readline-autoconf": ("configure", "readline.h"),
    "gmp-autoconf": ("configure", "gmp-h.in"),
    "zstd-make": ("Makefile", "lib/zstd.h"),
    "lz4-make": ("Makefile", "lib/lz4.h"),
    "autoconf": ("configure",),
    "cmake": ("CMakeLists.txt",),
    "meson": ("meson.build",),
    "make": ("Makefile",),
    "cargo": ("Cargo.toml",),
    "go": ("go.mod",),
}

LANGUAGE_SUFFIXES = {
    ".c": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".cxx": "C++",
    ".rs": "Rust",
    ".go": "Go",
}


def _exact_exists(root: Path, relative: str) -> bool:
    path = root / relative
    parent = path.parent
    if not parent.is_dir():
        return False
    return path.name in {entry.name for entry in parent.iterdir()}


def detect_project(library: Library, source_root: Path) -> Detection:
    missing = [
        marker
        for marker in library.project_markers
        if not _exact_exists(source_root, marker)
    ]
    if missing:
        raise AdapterError(
            f"source identity check failed for {library.identifier}; "
            f"missing markers: {', '.join(missing)}"
        )

    detected = []
    evidence = []
    for build_system, markers in BUILD_MARKERS.items():
        present = [marker for marker in markers if _exact_exists(source_root, marker)]
        if len(present) == len(markers):
            detected.append(build_system)
            evidence.extend(present)
    disallowed = set(detected) - set(library.allowed_build_systems)
    if disallowed:
        raise AdapterError(
            f"unexpected build systems for {library.identifier}: {sorted(disallowed)}"
        )
    if library.preferred_build_system not in detected:
        raise AdapterError(
            f"preferred adapter {library.preferred_build_system!r} was not detected "
            f"for {library.identifier}; detected={detected}"
        )

    languages = sorted(
        {
            LANGUAGE_SUFFIXES[path.suffix.lower()]
            for path in source_root.rglob("*")
            if path.is_file() and path.suffix.lower() in LANGUAGE_SUFFIXES
        }
    )
    if not languages:
        raise AdapterError(f"no supported source language detected in {source_root}")
    return Detection(
        build_system=library.preferred_build_system,
        evidence=tuple(sorted(set(evidence))),
        languages=tuple(languages),
        project_markers=library.project_markers,
    )


def tool_text(command: tuple[str, ...]) -> str:
    return " ".join(command)


def _android_ndk_root(route: Route) -> Path:
    """Recover the reviewed NDK root from a qualified target wrapper path."""

    compiler = Path(route.compiler[0])
    marker = ("toolchains", "llvm", "prebuilt", "linux-x86_64", "bin")
    parts = compiler.parts
    for index in range(len(parts) - len(marker)):
        if parts[index : index + len(marker)] == marker:
            return Path(*parts[:index])
    raise AdapterError(
        f"Android route {route.id} compiler is not inside a Linux NDK toolchain"
    )


def _configure_host(route: Route) -> str:
    """Return the reviewed GNU host tuple for a non-Apple C route."""

    hosts = {
        ("linux", "x86_64"): "x86_64-linux-gnu",
        ("linux", "arm"): "arm-linux-gnueabihf",
        ("linux", "aarch64"): "aarch64-linux-gnu",
        ("linux", "mips"): "mips-linux-gnu",
        ("linux", "mipsel"): "mipsel-linux-gnu",
        ("linux", "powerpc"): "powerpc-linux-gnu",
        ("linux", "sh4"): "sh4-linux-gnu",
        ("linux", "m68k"): "m68k-linux-gnu",
        ("windows", "x86_64"): "x86_64-w64-mingw32",
        ("android", "aarch64"): "aarch64-linux-android",
        ("android", "arm"): "arm-linux-androideabi",
        ("android", "x86_64"): "x86_64-linux-android",
        ("android", "i686"): "i686-linux-android",
    }
    host = hosts.get((route.target_os, route.architecture))
    if host is None:
        raise AdapterError(
            f"no reviewed configure host for {route.target_os}/{route.architecture}"
        )
    return host


def _cxx_compiler(route: Route) -> str:
    """Derive the adjacent C++ driver used only by configure-time probes."""

    command = list(route.compiler)
    executable = Path(command[0])
    if executable.name.endswith("gcc"):
        executable = executable.with_name(f"{executable.name[:-3]}g++")
    elif executable.name.endswith("clang"):
        executable = executable.with_name(f"{executable.name}++")
    else:
        raise AdapterError(
            f"cannot derive configure-time C++ driver for route {route.id}"
        )
    command[0] = str(executable)
    return tool_text(tuple(command))


def _meson_values(values: tuple[str, ...]) -> str:
    escaped = [value.replace("\\", "\\\\").replace("'", "\\'") for value in values]
    return "[" + ", ".join(f"'{value}'" for value in escaped) + "]"


def prepare_build_workspace(
    build_system: str,
    *,
    route: Route,
    compiler_flags: tuple[str, ...],
    source_root: Path,
) -> None:
    """Write fixed adapter-owned files which cannot be supplied by recipes."""

    if build_system == "boringssl-cmake":
        generated = source_root / "err_data.c"
        if not generated.is_file():
            raise AdapterError("BoringSSL source lacks its pinned err_data.c")
        # This pinned Android source snapshot promotes all warnings to errors.
        # Cross sysroots can legitimately provide newer ARM HWCAP definitions
        # than the snapshot, producing harmless macro-redefinition warnings.
        # Remove only the exact upstream -Werror token: warning policy must not
        # make an otherwise valid compilation route unusable.
        cmake_lists = source_root / "src/CMakeLists.txt"
        cmake_text = cmake_lists.read_text(encoding="utf-8")
        warning_policy = 'set(C_CXX_FLAGS "-Werror '
        if cmake_text.count(warning_policy) != 1:
            raise AdapterError("BoringSSL warning-policy patch no longer applies")
        cmake_lists.write_text(
            cmake_text.replace(warning_policy, 'set(C_CXX_FLAGS "', 1),
            encoding="utf-8",
        )
        # Debian's source-only BoringSSL archive omits googletest, while the
        # upstream CMake graph still declares (but need not build) its test
        # target.  A source-less translation unit lets CMake generate the
        # graph without fetching or compiling an unpinned dependency.
        gtest = source_root / "src/third_party/googletest/src/gtest-all.cc"
        gtest.parent.mkdir(parents=True, exist_ok=True)
        gtest.write_text(
            "// FIDB adapter placeholder: the boringssl_gtest target is not built.\n",
            encoding="utf-8",
        )
        shim = source_root / "fidb-boringssl-go"
        shim.write_text(
            "#!/bin/sh\n"
            'if [ "$#" -eq 2 ] && [ "$1" = run ] && '
            '[ "$2" = err_data_generate.go ]; then\n'
            '  exec cat "$(dirname "$0")/err_data.c"\n'
            "fi\n"
            'echo "unsupported BoringSSL generator invocation: $*" >&2\n'
            "exit 64\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        return
    if build_system == "libedit-autoconf":
        readline = source_root / "src/readline.c"
        text = readline.read_text(encoding="utf-8")
        original = """char *
username_completion_function(const char *text, int state)
{
	struct passwd *pass = NULL;
"""
        replacement = """char *
username_completion_function(const char *text, int state)
{
#if defined(__ANDROID__)
	(void)text;
	(void)state;
	return NULL;
#else
	struct passwd *pass = NULL;
"""
        ending = """	return strdup(pass->pw_name);
}


/*
 * el-compatible wrapper to send TSTP on ^Z
 */
"""
        patched_ending = """	return strdup(pass->pw_name);
#endif
}


/*
 * el-compatible wrapper to send TSTP on ^Z
 */
"""
        if text.count(original) != 1 or text.count(ending) != 1:
            raise AdapterError("libedit Android compatibility patch no longer applies")
        readline.write_text(
            text.replace(original, replacement, 1).replace(ending, patched_ending, 1),
            encoding="utf-8",
        )
        return
    if build_system == "pango-meson":
        # Pango 1.58.2 promotes -Wunused-but-set-variable to an error.  Clang
        # 23 widened that warning group to include otherwise-valid static
        # parent-class variables emitted by GLib's type macros, while the
        # reviewed Clang 15 lane does not.  Remove only this upstream warning
        # promotion; ordinary warnings and every other explicit -Werror stay
        # intact, and generated code is unchanged.
        meson_build = source_root / "meson.build"
        text = meson_build.read_text(encoding="utf-8")
        warning_policy = "    '-Werror=unused-but-set-variable',\n"
        if text.count(warning_policy) != 1:
            raise AdapterError("Pango warning-policy patch no longer applies")
        meson_build.write_text(
            text.replace(warning_policy, "", 1),
            encoding="utf-8",
        )
    if (
        build_system == "glib-meson"
        and route.id == "windows-x86-64-llvm-mingw-clang-15"
    ):
        # GLib 2.88's UWP package enumerator needs WinRT headers which are not
        # present in the reviewed 2022 llvm-mingw SDK used by the Clang 15
        # edge route.  Keep ordinary Win32 GIO intact and replace only that
        # optional enumerator with an explicit, link-complete unsupported
        # result.  Newer llvm-mingw routes retain the upstream implementation.
        package_parser = source_root / "gio/gwin32packageparser.c"
        if not package_parser.is_file():
            raise AdapterError("GLib Win32 package parser source is missing")
        package_parser.write_text(
            """/* FIDB compatibility adapter for the reviewed llvm-mingw 2022 SDK. */
#include "config.h"
#include "gwin32packageparser.h"

gboolean
g_win32_package_parser_enum_packages (GWin32PackageParserCallback   callback,
                                      gpointer                      user_data,
                                      GError                      **error)
{
  (void) callback;
  (void) user_data;
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                       "UWP package enumeration is unavailable with this SDK");
  return FALSE;
}
""",
            encoding="utf-8",
        )
    if build_system not in {
        "glib-meson",
        "gdk-pixbuf-meson",
        "pango-meson",
        "libdbus-meson",
        "fontconfig-meson",
        "cairo-meson",
    }:
        return
    machines = {
        ("linux", "x86_64"): ("linux", "x86_64", "x86_64", "little"),
        ("linux", "arm"): ("linux", "arm", "armv7", "little"),
        ("linux", "aarch64"): ("linux", "aarch64", "aarch64", "little"),
        ("linux", "mips"): ("linux", "mips", "mips", "big"),
        ("linux", "mipsel"): ("linux", "mips", "mipsel", "little"),
        ("linux", "powerpc"): ("linux", "ppc", "ppc", "big"),
        ("linux", "sh4"): ("linux", "sh4", "sh4", "little"),
        ("linux", "m68k"): ("linux", "m68k", "m68k", "big"),
        ("windows", "x86_64"): ("windows", "x86_64", "x86_64", "little"),
        ("android", "aarch64"): ("android", "aarch64", "aarch64", "little"),
        ("android", "arm"): ("android", "arm", "armv7", "little"),
        ("android", "x86_64"): ("android", "x86_64", "x86_64", "little"),
        ("android", "i686"): ("android", "x86", "i686", "little"),
    }
    machine = machines.get((route.target_os, route.architecture))
    if machine is None:
        raise AdapterError(
            f"no reviewed Meson machine for {route.target_os}/{route.architecture}"
        )
    system, cpu_family, cpu, endian = machine
    binary_rows = [
        "[binaries]",
        f"c = {_meson_values(route.compiler)}",
        f"cpp = {_meson_values((_cxx_compiler(route),))}",
        f"ar = {_meson_values(route.archiver)}",
        "pkg-config = 'pkg-config'",
    ]
    if build_system in {"gdk-pixbuf-meson", "pango-meson"}:
        glib_tools = source_root / "fidb-inputs/glib-2.88.3/gobject"
        binary_rows.extend(
            (
                "glib-genmarshal = "
                f"{_meson_values(('/usr/bin/python3', str(glib_tools / 'glib-genmarshal.in')))}",
                "glib-mkenums = "
                f"{_meson_values(('/usr/bin/python3', str(glib_tools / 'glib-mkenums.in')))}",
            )
        )
    meson_c_args = compiler_flags
    meson_c_link_args: tuple[str, ...] = ()
    if build_system == "glib-meson" and route.target_os == "android":
        iconv_prefix = source_root / "fidb-deps/libiconv-install"
        meson_c_args = (*meson_c_args, f"-I{iconv_prefix}/include")
        meson_c_link_args = (f"-L{iconv_prefix}/lib", "-liconv")
    path = source_root / "fidb-cross.ini"
    path.write_text(
        "\n".join(
            (
                *binary_rows,
                "",
                "[host_machine]",
                f"system = '{system}'",
                f"cpu_family = '{cpu_family}'",
                f"cpu = '{cpu}'",
                f"endian = '{endian}'",
                "",
                "[properties]",
                "needs_exe_wrapper = true",
                "growing_stack = false",
                "",
                "[built-in options]",
                "default_library = 'static'",
                f"c_args = {_meson_values(meson_c_args)}",
                f"cpp_args = {_meson_values(meson_c_args)}",
                f"c_link_args = {_meson_values(meson_c_link_args)}",
                f"cpp_link_args = {_meson_values(meson_c_link_args)}",
                "",
            )
        ),
        encoding="utf-8",
    )


AUTOCONF_ADAPTERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "sqlite-autoconf": (
        ("--disable-shared", "--enable-static"),
        ("libsqlite3.a",),
    ),
    "xz-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-xz",
            "--disable-doc",
            "--disable-nls",
        ),
        ("-C", "src/liblzma", "liblzma.la"),
    ),
    "pcre2-autoconf": (
        ("--disable-shared", "--enable-static"),
        ("libpcre2-8.la",),
    ),
    "gettext-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-java",
            "--disable-csharp",
            "--with-included-libintl",
        ),
        # The directory's recursive `all` target builds its private gnulib
        # archive before libintl; the leaf libintl target alone omits that
        # dependency traversal in gettext 1.0.
        ("-C", "gettext-runtime/intl", "all"),
    ),
    "nghttp2-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-app",
            "--disable-examples",
            "--disable-hpack-tools",
            "--disable-failmalloc",
        ),
        ("-C", "lib", "libnghttp2.la"),
    ),
    "readline-autoconf": (
        ("--disable-shared", "--enable-static"),
        ("libreadline.a", "libhistory.a"),
    ),
    "gmp-autoconf": (
        ("--disable-shared", "--enable-static"),
        # GMP's top-level `all` target first builds host-side generators for
        # tables and headers which are prerequisites of the target library.
        ("all",),
    ),
    "freetype-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--with-zlib=no",
            "--with-bzip2=no",
            "--with-png=no",
            "--with-harfbuzz=no",
            "--with-brotli=no",
        ),
        ("all",),
    ),
    "libltdl-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--enable-ltdl-install",
        ),
        ("libltdl/libltdl.la",),
    ),
    "libiconv-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-nls",
        ),
        ("all",),
    ),
    "libjpeg-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
        ),
        ("libjpeg.la",),
    ),
    "expat-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--without-xmlwf",
            "--without-examples",
            "--without-tests",
            "--without-docbook",
        ),
        ("-C", "lib", "libexpat.la"),
    ),
    "libunistring-autoconf": (
        ("--disable-shared", "--enable-static", "--disable-rpath"),
        # The library target alone does not depend on generated public
        # headers such as unictype.h.  The directory's all target supplies
        # those ordering edges while remaining scoped to the library.
        ("-C", "lib", "all"),
    ),
    "libtiff-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-tools",
            "--disable-tests",
            "--disable-contrib",
            "--disable-docs",
            "--disable-zlib",
            "--disable-libdeflate",
            "--disable-jpeg",
            "--disable-old-jpeg",
            "--disable-jbig",
            "--disable-lerc",
            "--disable-lzma",
            "--disable-zstd",
            "--disable-webp",
            "--disable-sphinx",
        ),
        ("-C", "libtiff", "libtiff.la"),
    ),
    "magickcore-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-openmp",
            "--disable-opencl",
            "--disable-docs",
            "--disable-installed",
            "--enable-hdri",
            "--with-quantum-depth=16",
            "--without-utilities",
            "--without-magick-plus-plus",
            "--without-perl",
            "--without-bzlib",
            "--without-zip",
            "--without-zlib",
            "--without-zstd",
            "--without-djvu",
            "--without-fontconfig",
            "--without-freetype",
            "--without-raqm",
            "--without-gdi32",
            "--without-dmr",
            "--without-heic",
            "--without-jbig",
            "--without-jpeg",
            "--without-jxl",
            "--without-lcms",
            "--without-openjp2",
            "--without-lqr",
            "--without-lzma",
            "--without-openexr",
            "--without-pango",
            "--without-png",
            "--without-raw",
            "--without-tiff",
            "--without-webp",
            "--without-xml",
            "--without-x",
        ),
        ("MagickCore/libMagickCore-7.Q16HDRI.la",),
    ),
    "libffi-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-docs",
            "--disable-multi-os-directory",
        ),
        ("all",),
    ),
    "libxml2-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--without-python",
            "--without-iconv",
            "--without-icu",
            "--without-zlib",
            "--without-lzma",
            "--without-readline",
            "--without-history",
            "--without-modules",
            "--without-http",
            "--without-docs",
        ),
        ("libxml2.la",),
    ),
    "curl-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-docs",
            "--disable-manual",
            "--disable-threaded-resolver",
            "--without-ssl",
            "--without-zlib",
            "--without-brotli",
            "--without-zstd",
            "--without-libidn2",
            "--without-libpsl",
            "--without-libgsasl",
            "--without-nghttp2",
            "--without-nghttp3",
            "--without-quiche",
            "--without-libssh2",
            "--without-librtmp",
            "--disable-ldap",
            "--disable-ldaps",
            "--without-ldap",
        ),
        ("-C", "lib", "libcurl.la"),
    ),
    "jansson-autoconf": (
        ("--disable-shared", "--enable-static"),
        ("-C", "src", "libjansson.la"),
    ),
    "ncurses-autoconf": (
        (
            "--without-shared",
            "--with-normal",
            "--with-termlib",
            "--without-ada",
            "--without-cxx",
            "--without-cxx-binding",
            "--without-progs",
            "--without-tests",
            "--without-manpages",
            "--disable-widec",
        ),
        ("libs",),
    ),
    "libmicrohttpd-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-doc",
            "--disable-examples",
            "--disable-tools",
            "--disable-curl",
            "--enable-https=no",
        ),
        ("-C", "src/microhttpd", "libmicrohttpd.la"),
    ),
    "hwloc-autoconf": (
        (
            "--disable-shared",
            "--enable-static",
            "--disable-cairo",
            "--disable-libxml2",
            "--disable-io",
            "--disable-pci",
            "--disable-opencl",
            "--disable-cuda",
            "--disable-nvml",
            "--disable-rsmi",
            "--disable-levelzero",
            "--disable-libudev",
            "--enable-plugins=no",
        ),
        ("-C", "hwloc", "libhwloc.la"),
    ),
    "libpcap-autoconf": (
        (
            "--disable-shared",
            "--disable-usb",
            "--disable-bluetooth",
            "--disable-dbus",
            "--disable-rdma",
            "--without-libnl",
            "--without-dag",
            "--without-snf",
            "--without-turbocap",
            "--without-dpdk",
        ),
        ("libpcap.a",),
    ),
}


CMAKE_ADAPTERS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "boringssl-cmake": (
        (
            "-DBUILD_TESTING=OFF",
            "-DOPENSSL_NO_ASM=1",
        ),
        ("crypto", "ssl"),
    ),
    "harfbuzz-cmake": (
        (
            "-DHB_BUILD_UTILS=OFF",
            "-DHB_HAVE_CAIRO=OFF",
            "-DHB_HAVE_FREETYPE=OFF",
            "-DHB_HAVE_GRAPHITE2=OFF",
            "-DHB_HAVE_GLIB=OFF",
            "-DHB_HAVE_ICU=OFF",
            "-DHB_HAVE_GOBJECT=OFF",
            "-DHB_HAVE_INTROSPECTION=OFF",
            "-DCMAKE_DISABLE_FIND_PACKAGE_PNG=ON",
            "-DCMAKE_DISABLE_FIND_PACKAGE_ZLIB=ON",
            "-DHB_BUILD_SUBSET=ON",
            "-DHB_BUILD_RASTER=ON",
            "-DHB_BUILD_VECTOR=ON",
            "-DHB_BUILD_GPU=ON",
            "-DHB_BUILD_GPU_DEMO=OFF",
        ),
        (
            "harfbuzz",
            "harfbuzz-subset",
            "harfbuzz-raster",
            "harfbuzz-vector",
            "harfbuzz-gpu",
        ),
    ),
    "fmt-cmake": (
        (
            "-DFMT_DOC=OFF",
            "-DFMT_TEST=OFF",
            "-DFMT_INSTALL=OFF",
            "-DFMT_OS=OFF",
            "-DFMT_MODULE=OFF",
            "-DFMT_PEDANTIC=OFF",
            "-DFMT_WERROR=OFF",
        ),
        ("fmt",),
    ),
    "brotli-cmake": (
        ("-DBROTLI_BUILD_TOOLS=OFF", "-DBROTLI_DISABLE_TESTS=ON"),
        ("brotlicommon", "brotlidec", "brotlienc"),
    ),
    "libjpeg-turbo-cmake": (
        (
            "-DENABLE_SHARED=OFF",
            "-DENABLE_STATIC=ON",
            "-DWITH_SIMD=OFF",
            "-DWITH_TOOLS=OFF",
            "-DWITH_TESTS=OFF",
            "-DWITH_TURBOJPEG=ON",
            "-DWITH_SYSTEM_ZLIB=OFF",
            "-DWITH_SYSTEM_SPNG=OFF",
        ),
        ("jpeg-static", "turbojpeg-static"),
    ),
    "libyaml-cmake": (
        (
            "-DBUILD_SHARED_LIBS=OFF",
            "-DBUILD_TESTING=OFF",
            "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
        ),
        ("yaml",),
    ),
    "poppler-cmake": (
        (
            "-DBUILD_SHARED_LIBS=OFF",
            "-DBUILD_GTK_TESTS=OFF",
            "-DBUILD_QT5_TESTS=OFF",
            "-DBUILD_QT6_TESTS=OFF",
            "-DBUILD_CPP_TESTS=OFF",
            "-DBUILD_MANUAL_TESTS=OFF",
            "-DENABLE_UTILS=OFF",
            "-DENABLE_CPP=OFF",
            "-DENABLE_GLIB=OFF",
            "-DENABLE_GOBJECT_INTROSPECTION=OFF",
            "-DENABLE_GTK_DOC=OFF",
            "-DENABLE_QT5=OFF",
            "-DENABLE_QT6=OFF",
            "-DENABLE_LIBOPENJPEG=OFF",
            "-DENABLE_LIBJPEG=OFF",
            "-DENABLE_LIBPNG=OFF",
            "-DCMAKE_DISABLE_FIND_PACKAGE_PNG=ON",
            "-DENABLE_LCMS=OFF",
            "-DENABLE_LIBCURL=OFF",
            "-DENABLE_LIBTIFF=OFF",
            "-DENABLE_NSS3=OFF",
            "-DENABLE_GPGME=OFF",
            "-DENABLE_ZLIB_UNCOMPRESS=OFF",
            "-DENABLE_HARFBUZZ=OFF",
            "-DENABLE_BOOST=OFF",
            "-DRUN_GPERF_IF_PRESENT=OFF",
            # Poppler does not define C++ modules.  CMake otherwise enables
            # dependency scanning for its C++23 sources and invokes the host
            # clang-scan-deps binary, which cannot discover the pinned
            # llvm-mingw clang-17 target's standard-library headers.
            "-DCMAKE_CXX_SCAN_FOR_MODULES=OFF",
        ),
        ("poppler",),
    ),
    "libpng-cmake": (
        (
            "-DPNG_SHARED=OFF",
            "-DPNG_STATIC=ON",
            "-DPNG_TESTS=OFF",
            "-DPNG_TOOLS=OFF",
            "-DPNG_EXECUTABLES=OFF",
            "-DCMAKE_STATIC_LIBRARY_PREFIX=lib",
        ),
        ("png_static",),
    ),
    "libuv-cmake": (
        (
            "-DLIBUV_BUILD_SHARED=OFF",
            "-DLIBUV_BUILD_TESTS=OFF",
            "-DLIBUV_BUILD_BENCH=OFF",
            "-DBUILD_TESTING=OFF",
        ),
        ("uv_a",),
    ),
    "openjpeg-cmake": (
        (
            "-DBUILD_SHARED_LIBS=OFF",
            "-DBUILD_STATIC_LIBS=ON",
            "-DBUILD_CODEC=OFF",
            "-DBUILD_JPIP=OFF",
            "-DBUILD_VIEWER=OFF",
            "-DBUILD_JAVA=OFF",
            "-DBUILD_TESTING=OFF",
            "-DBUILD_DOC=OFF",
        ),
        ("openjp2",),
    ),
    "opus-cmake": (
        (
            "-DOPUS_BUILD_SHARED_LIBRARY=OFF",
            "-DOPUS_BUILD_TESTING=OFF",
            "-DOPUS_BUILD_PROGRAMS=OFF",
            "-DOPUS_STACK_PROTECTOR=OFF",
        ),
        ("opus",),
    ),
    "scotch-cmake": (
        (
            "-DBUILD_FORTRAN=OFF",
            "-DTHREADS=OFF",
            "-DBUILD_PTSCOTCH=OFF",
            "-DBUILD_LIBESMUMPS=OFF",
            "-DBUILD_LIBSCOTCHMETIS=OFF",
            "-DUSE_ZLIB=OFF",
            "-DUSE_LZMA=OFF",
            "-DUSE_BZ2=OFF",
            "-DENABLE_TESTS=OFF",
        ),
        ("scotch",),
    ),
    "opencl-loader-cmake": (
        (
            "-DOPENCL_ICD_LOADER_BUILD_SHARED_LIBS=OFF",
            "-DENABLE_OPENCL_LAYERS=OFF",
            "-DENABLE_OPENCL_LAYERINFO=OFF",
            # Static-library try-compiles cannot prove these functions link.
            # Force the portable getenv fallback for cross targets.
            "-DHAVE_SECURE_GETENV=OFF",
            "-DHAVE___SECURE_GETENV=OFF",
        ),
        ("OpenCL",),
    ),
    "protobuf-cmake": (
        (
            "-Dprotobuf_BUILD_SHARED_LIBS=OFF",
            "-Dprotobuf_BUILD_TESTS=OFF",
            "-Dprotobuf_BUILD_CONFORMANCE=OFF",
            "-Dprotobuf_BUILD_EXAMPLES=OFF",
            "-Dprotobuf_BUILD_PROTOC_BINARIES=OFF",
            "-Dprotobuf_BUILD_LIBPROTOBUF=ON",
            "-Dprotobuf_BUILD_LIBPROTOC=OFF",
            "-Dprotobuf_BUILD_LIBUPB=OFF",
            # Do not let CMake discover an unpinned host zlib while crossing.
            "-Dprotobuf_WITH_ZLIB=OFF",
            "-Dprotobuf_FORCE_FETCH_DEPENDENCIES=ON",
            "-DFETCHCONTENT_FULLY_DISCONNECTED=ON",
        ),
        ("libprotobuf",),
    ),
    "mbedtls-cmake": (
        (
            "-DENABLE_PROGRAMS=OFF",
            "-DENABLE_TESTING=OFF",
            "-DUSE_STATIC_MBEDTLS_LIBRARY=ON",
            "-DUSE_SHARED_MBEDTLS_LIBRARY=OFF",
            "-DMBEDTLS_FATAL_WARNINGS=OFF",
            "-DGEN_FILES=OFF",
        ),
        ("tfpsacrypto", "mbedx509", "mbedtls"),
    ),
    "wolfssl-cmake": (
        (
            "-DWOLFSSL_REPRODUCIBLE_BUILD=yes",
            "-DWOLFSSL_INSTALL=no",
            "-DWOLFSSL_ASM=no",
            "-DWOLFSSL_EXAMPLES=no",
            "-DWOLFSSL_CRYPT_TESTS=no",
            # Windows has gmtime_s, not the POSIX gmtime_r contract. A static
            # try-compile otherwise reports a false positive while crossing.
            "-DHAVE_GMTIME_R=OFF",
        ),
        ("wolfssl",),
    ),
}


def _cmake_target_options(route: Route) -> tuple[str, ...]:
    systems = {"linux": "Linux", "windows": "Windows", "android": "Android"}
    system = systems.get(route.target_os)
    if system is None:
        raise AdapterError(
            f"no reviewed CMake target for {route.target_os}/{route.architecture}"
        )
    options = [f"-DCMAKE_SYSTEM_NAME={system}"]
    if route.target_os == "android":
        abi = {
            "aarch64": "arm64-v8a",
            "arm": "armeabi-v7a",
            "x86_64": "x86_64",
            "i686": "x86",
        }.get(route.architecture)
        if abi is None:
            raise AdapterError(
                f"no reviewed Android CMake ABI for {route.architecture}"
            )
        options.extend(
            (
                f"-DCMAKE_ANDROID_NDK={_android_ndk_root(route)}",
                f"-DCMAKE_ANDROID_ARCH_ABI={abi}",
                "-DCMAKE_SYSTEM_VERSION=21",
            )
        )
    else:
        options.append(f"-DCMAKE_SYSTEM_PROCESSOR={route.architecture}")
    return tuple(options)


def build_commands(
    build_system: str,
    *,
    route: Route,
    compiler_flags: tuple[str, ...],
    jobs: int,
    source_root: Path | None = None,
) -> tuple[tuple[str, ...], ...]:
    compiler = tool_text(route.compiler)
    archiver = tool_text(route.archiver)
    ranlib = tool_text(route.ranlib)
    flags = " ".join(compiler_flags)
    if build_system == "openssl-configure":
        if route.target_os == "windows" and route.architecture == "x86_64":
            target = "mingw64"
        elif route.target_os == "linux":
            target = {
                "x86_64": "linux-x86_64",
                "arm": "linux-armv4",
                "aarch64": "linux-aarch64",
                "mips": "linux-mips32",
                "mipsel": "linux-mips32",
                "powerpc": "linux-ppc",
                "sh4": "linux-generic32",
                "m68k": "linux-generic32",
            }.get(route.architecture, "")
        elif route.target_os == "android":
            target = {
                "aarch64": "android-arm64",
                "arm": "android-arm",
                "i686": "android-x86",
                "x86_64": "android-x86_64",
            }.get(route.architecture, "")
        else:
            target = ""
        if not target:
            raise AdapterError(
                f"no OpenSSL Configure target for {route.target_os}/{route.architecture}"
            )
        configure = [
            "perl",
            "Configure",
            target,
            "no-shared",
            "no-tests",
            "no-docs",
            "no-module",
        ]
        if route.target_os == "android":
            configure.append("-D__ANDROID_API__=21")
        return (
            tuple(configure),
            ("make", f"-j{jobs}", "build_libs"),
        )
    if build_system == "autoconf":
        return (
            ("sh", "configure", "--static"),
            (
                "make",
                f"-j{jobs}",
                "libz.a",
                f"AR={archiver}",
                "ARFLAGS=rc",
                f"RANLIB={ranlib}",
            ),
        )
    if build_system == "make":
        return (
            (
                "make",
                f"-j{jobs}",
                "libbz2.a",
                f"CC={compiler}",
                f"CFLAGS=-Wall -Winline -D_FILE_OFFSET_BITS=64 {flags}",
                f"AR={archiver}",
                f"RANLIB={ranlib}",
            ),
        )
    if build_system == "krb5-autoconf":
        return (
            ("cmake", "-E", "make_directory", "fidb-build"),
            (
                "cmake",
                "-E",
                "chdir",
                "fidb-build",
                "sh",
                "../src/configure",
                f"--host={_configure_host(route)}",
                "--disable-shared",
                "--enable-static",
                "--without-libedit",
                "--without-readline",
                "--without-system-verto",
                "--without-ldap",
                "--without-hesiod",
            ),
            ("make", f"-j{jobs}", "-C", "fidb-build/util", "all"),
            ("make", f"-j{jobs}", "-C", "fidb-build/include", "all"),
            ("make", f"-j{jobs}", "-C", "fidb-build/lib", "all"),
            # The top-level library directory contains a convenience symlink
            # to the real archive in lib/krb5. Keep only the real archive so
            # discovery has one unambiguous, inspectable input.
            ("cmake", "-E", "remove", "fidb-build/lib/libkrb5.a"),
        )
    if build_system == "e2fsprogs-comerr-autoconf":
        return (
            (
                "sh",
                "configure",
                f"--host={_configure_host(route)}",
                "--disable-elf-shlibs",
                "--disable-bsd-shlibs",
                "--enable-libuuid",
                "--enable-libblkid",
                "--disable-debugfs",
                "--disable-imager",
                "--disable-resizer",
                "--disable-defrag",
                "--disable-fsck",
                "--disable-uuidd",
                "--disable-fuse2fs",
            ),
            ("make", f"-j{jobs}", "-C", "lib/et", "libcom_err.a"),
            # e2fsprogs hard-links the same archive into lib/. Archive
            # discovery intentionally rejects duplicate paths, so retain the
            # canonical lib/et output only.
            ("cmake", "-E", "remove", "lib/libcom_err.a"),
        )
    if build_system == "libedit-autoconf":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("libedit adapter requires an absolute source root")
        dependency_source = source_root / "fidb-inputs/ncurses-6.6"
        dependency_build = source_root / "fidb-deps/ncurses-build"
        dependency_install = source_root / "fidb-deps/ncurses-install"
        return (
            ("cmake", "-E", "make_directory", str(dependency_build)),
            (
                "cmake",
                "-E",
                "chdir",
                str(dependency_build),
                "sh",
                str(dependency_source / "configure"),
                f"--host={_configure_host(route)}",
                f"--prefix={dependency_install}",
                "--without-shared",
                "--with-normal",
                "--with-termlib",
                "--without-ada",
                "--without-cxx",
                "--without-cxx-binding",
                "--without-progs",
                "--without-tests",
                "--without-manpages",
                "--disable-widec",
            ),
            ("make", f"-j{jobs}", "-C", str(dependency_build), "libs"),
            (
                "make",
                "-C",
                str(dependency_build),
                "install.includes",
                "install.libs",
            ),
            (
                "env",
                (
                    f"CPPFLAGS=-I{dependency_install}/include "
                    f"-I{dependency_install}/include/ncurses"
                ),
                f"LDFLAGS=-L{dependency_install}/lib",
                "sh",
                "configure",
                f"--host={_configure_host(route)}",
                "--disable-shared",
                "--enable-static",
                "--disable-examples",
            ),
            (
                "make",
                "-C",
                "src",
                "vi.h",
                "emacs.h",
                "common.h",
                "fcns.h",
                "help.h",
                "func.h",
            ),
            ("make", f"-j{jobs}", "-C", "src", "libedit.la"),
        )
    if build_system == "libssh2-autoconf":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("libssh2 adapter requires an absolute source root")
        dependency_source = source_root / "fidb-inputs/wolfssl-5.9.2-1"
        dependency_build = source_root / "fidb-deps/wolfssl-build"
        dependency_install = source_root / "fidb-deps/wolfssl-install"
        dependency_configure = (
            "cmake",
            "-S",
            str(dependency_source),
            "-B",
            str(dependency_build),
            "-G",
            "Ninja",
            "-DWOLFSSL_REPRODUCIBLE_BUILD=yes",
            "-DWOLFSSL_INSTALL=yes",
            "-DWOLFSSL_OPENSSLEXTRA=yes",
            "-DBUILD_SHARED_LIBS=OFF",
            "-DWOLFSSL_ASM=no",
            "-DWOLFSSL_EXAMPLES=no",
            "-DWOLFSSL_CRYPT_TESTS=no",
            "-DHAVE_GMTIME_R=OFF",
            f"-DCMAKE_INSTALL_PREFIX={dependency_install}",
            "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
            f"-DCMAKE_C_COMPILER={compiler}",
            f"-DCMAKE_CXX_COMPILER={_cxx_compiler(route)}",
            f"-DCMAKE_AR={archiver}",
            f"-DCMAKE_RANLIB={ranlib}",
            f"-DCMAKE_C_FLAGS={flags}",
            f"-DCMAKE_CXX_FLAGS={flags}",
            *_cmake_target_options(route),
        )
        return (
            dependency_configure,
            (
                "cmake",
                "--build",
                str(dependency_build),
                "--parallel",
                str(jobs),
                "--target",
                "wolfssl",
            ),
            ("cmake", "--install", str(dependency_build)),
            (
                "sh",
                "./configure",
                f"--host={_configure_host(route)}",
                "--disable-shared",
                "--enable-static",
                "--disable-examples-build",
                "--disable-docker-tests",
                "--disable-sshd-tests",
                "--with-crypto=wolfssl",
                f"--with-libwolfssl-prefix={dependency_install}",
                "--without-libz",
            ),
            ("make", f"-j{jobs}", "-C", "src", "libssh2.la"),
        )
    if build_system == "libxcb-autoconf":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("libxcb adapter requires an absolute source root")
        dependency_root = source_root / "fidb-deps"
        dependency_prefix = dependency_root / "xcb-prefix"
        xorgproto_source = source_root / "fidb-inputs/xorgproto-2024.1"
        xcbproto_source = source_root / "fidb-inputs/xcb-proto-1.17.0"
        libxau_source = source_root / "fidb-inputs/libxau-1.0.12"
        xorgproto_build = dependency_root / "xorgproto-build"
        xcbproto_build = dependency_root / "xcb-proto-build"
        libxau_build = dependency_root / "libxau-build"
        pkg_config_libdir = (
            f"{dependency_prefix}/lib/pkgconfig:" f"{dependency_prefix}/share/pkgconfig"
        )
        dependency_environment = (
            "env",
            f"PKG_CONFIG_LIBDIR={pkg_config_libdir}",
            "PKG_CONFIG_PATH=",
            "PKG_CONFIG_SYSROOT_DIR=",
        )
        extension_options = tuple(
            f"--disable-{name}"
            for name in (
                "composite",
                "damage",
                "dbe",
                "dpms",
                "dri2",
                "dri3",
                "ge",
                "glx",
                "present",
                "randr",
                "record",
                "render",
                "resource",
                "screensaver",
                "shape",
                "shm",
                "sync",
                "xevie",
                "xfixes",
                "xfree86-dri",
                "xinerama",
                "xinput",
                "xkb",
                "xprint",
                "selinux",
                "xtest",
                "xv",
                "xvmc",
            )
        )
        return (
            (
                "cmake",
                "-E",
                "make_directory",
                str(dependency_prefix),
                str(xorgproto_build),
                str(xcbproto_build),
                str(libxau_build),
            ),
            (
                "cmake",
                "-E",
                "chdir",
                str(xorgproto_build),
                "env",
                "CC=/usr/bin/cc",
                "sh",
                str(xorgproto_source / "configure"),
                f"--prefix={dependency_prefix}",
                "--disable-specs",
            ),
            ("make", f"-j{jobs}", "-C", str(xorgproto_build), "install"),
            (
                "cmake",
                "-E",
                "chdir",
                str(xcbproto_build),
                "env",
                "CC=/usr/bin/cc",
                "PYTHON=/usr/bin/python3",
                "sh",
                str(xcbproto_source / "configure"),
                f"--prefix={dependency_prefix}",
            ),
            ("make", f"-j{jobs}", "-C", str(xcbproto_build), "install"),
            (
                "cmake",
                "-E",
                "chdir",
                str(libxau_build),
                *dependency_environment,
                "sh",
                str(libxau_source / "configure"),
                f"--host={_configure_host(route)}",
                f"--prefix={dependency_prefix}",
                "--disable-shared",
                "--enable-static",
                "--disable-xthreads",
            ),
            ("make", f"-j{jobs}", "-C", str(libxau_build), "install"),
            (
                *dependency_environment,
                f"CPPFLAGS=-I{dependency_prefix}/include",
                f"LDFLAGS=-L{dependency_prefix}/lib",
                "PYTHON=/usr/bin/python3",
                "sh",
                "configure",
                f"--host={_configure_host(route)}",
                "--disable-shared",
                "--enable-static",
                "--disable-devel-docs",
                *extension_options,
            ),
            (
                "make",
                "-C",
                "src",
                "xproto.c",
                "bigreq.c",
                "xc_misc.c",
            ),
            ("make", f"-j{jobs}", "-C", "src", "libxcb.la"),
        )
    if build_system == "libx11-autoconf":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("libX11 adapter requires an absolute source root")
        dependency_root = source_root / "fidb-deps"
        dependency_prefix = dependency_root / "x11-prefix"
        xorgproto_source = source_root / "fidb-inputs/xorgproto-2024.1"
        xcbproto_source = source_root / "fidb-inputs/xcb-proto-1.17.0"
        libxau_source = source_root / "fidb-inputs/libxau-1.0.12"
        libxcb_source = source_root / "fidb-inputs/libxcb-1.17.0"
        xtrans_source = source_root / "fidb-inputs/xtrans-1.6.0"
        xorgproto_build = dependency_root / "xorgproto-build"
        xcbproto_build = dependency_root / "xcb-proto-build"
        libxau_build = dependency_root / "libxau-build"
        libxcb_build = dependency_root / "libxcb-build"
        xtrans_build = dependency_root / "xtrans-build"
        pkg_config_libdir = (
            f"{dependency_prefix}/lib/pkgconfig:" f"{dependency_prefix}/share/pkgconfig"
        )
        dependency_environment = (
            "env",
            f"PKG_CONFIG_LIBDIR={pkg_config_libdir}",
            "PKG_CONFIG_PATH=",
            "PKG_CONFIG_SYSROOT_DIR=",
        )
        host_environment = (
            "env",
            "CC=/usr/bin/cc",
            "CXX=/usr/bin/c++",
            "AR=/usr/bin/ar",
            "RANLIB=/usr/bin/ranlib",
        )
        extension_options = tuple(
            f"--disable-{name}"
            for name in (
                "composite",
                "damage",
                "dbe",
                "dpms",
                "dri2",
                "dri3",
                "ge",
                "glx",
                "present",
                "randr",
                "record",
                "render",
                "resource",
                "screensaver",
                "shape",
                "shm",
                "sync",
                "xevie",
                "xfixes",
                "xfree86-dri",
                "xinerama",
                "xinput",
                "xkb",
                "xprint",
                "selinux",
                "xtest",
                "xv",
                "xvmc",
            )
        )
        return (
            (
                "cmake",
                "-E",
                "make_directory",
                str(dependency_prefix),
                str(xorgproto_build),
                str(xcbproto_build),
                str(libxau_build),
                str(libxcb_build),
                str(xtrans_build),
            ),
            (
                "cmake",
                "-E",
                "chdir",
                str(xorgproto_build),
                *host_environment,
                "sh",
                str(xorgproto_source / "configure"),
                f"--prefix={dependency_prefix}",
                "--disable-specs",
            ),
            (
                *host_environment,
                "make",
                f"-j{jobs}",
                "-C",
                str(xorgproto_build),
                "install",
            ),
            (
                "cmake",
                "-E",
                "chdir",
                str(xcbproto_build),
                *host_environment,
                "PYTHON=/usr/bin/python3",
                "sh",
                str(xcbproto_source / "configure"),
                f"--prefix={dependency_prefix}",
            ),
            (
                *host_environment,
                "make",
                f"-j{jobs}",
                "-C",
                str(xcbproto_build),
                "install",
            ),
            (
                "cmake",
                "-E",
                "chdir",
                str(xtrans_build),
                *host_environment,
                "sh",
                str(xtrans_source / "configure"),
                f"--prefix={dependency_prefix}",
            ),
            (
                *host_environment,
                "make",
                f"-j{jobs}",
                "-C",
                str(xtrans_build),
                "install",
            ),
            (
                "cmake",
                "-E",
                "chdir",
                str(libxau_build),
                *dependency_environment,
                "sh",
                str(libxau_source / "configure"),
                f"--host={_configure_host(route)}",
                f"--prefix={dependency_prefix}",
                "--disable-shared",
                "--enable-static",
                "--disable-xthreads",
            ),
            ("make", f"-j{jobs}", "-C", str(libxau_build), "install"),
            (
                "cmake",
                "-E",
                "chdir",
                str(libxcb_build),
                *dependency_environment,
                f"CPPFLAGS=-I{dependency_prefix}/include",
                f"LDFLAGS=-L{dependency_prefix}/lib",
                "PYTHON=/usr/bin/python3",
                "sh",
                str(libxcb_source / "configure"),
                f"--host={_configure_host(route)}",
                f"--prefix={dependency_prefix}",
                "--disable-shared",
                "--enable-static",
                "--disable-devel-docs",
                *extension_options,
            ),
            ("make", f"-j{jobs}", "-C", str(libxcb_build), "install"),
            (
                *dependency_environment,
                f"CPPFLAGS=-I{dependency_prefix}/include",
                f"LDFLAGS=-L{dependency_prefix}/lib",
                "sh",
                "configure",
                f"--host={_configure_host(route)}",
                "--disable-shared",
                "--enable-static",
                "--disable-specs",
            ),
            (
                "make",
                "-C",
                "src",
                "ks_tables.h",
            ),
            (
                "make",
                f"-j{jobs}",
                "-C",
                "modules",
                "all",
            ),
            (
                "make",
                f"-j{jobs}",
                "-C",
                "src",
                "all",
            ),
        )
    if build_system == "musl-cross":
        if route.target_os != "linux":
            raise AdapterError("musl source builds are reviewed only for Linux")
        return (
            (
                "sh",
                "./configure",
                f"--target={_configure_host(route)}",
                "--disable-shared",
            ),
            ("make", f"-j{jobs}", "lib/libc.a"),
        )
    if build_system == "perl-native":
        if route.target_os != "linux" or route.architecture != "x86_64":
            raise AdapterError(
                "libperl is reviewed only for native-compatible Linux x86-64"
            )
        return (
            (
                "sh",
                "Configure",
                "-des",
                "-Dprefix=/usr",
                f"-Dcc={compiler}",
                f"-Dar={archiver}",
                f"-Dranlib={ranlib}",
                f"-Doptimize={flags}",
                f"-Dccflags={flags}",
                "-Dldflags=",
                "-Dlocincpth=/nonexistent",
                "-Dloclibpth=/nonexistent",
                "-Dlibs=-lpthread -ldl -lm -lutil -lc",
                "-Duseshrplib=false",
                "-Duseithreads=undef",
                "-Dusemultiplicity=undef",
            ),
            ("make", f"-j{jobs}", "libperl.a"),
        )
    if build_system == "qtbase-cmake":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("QtBase adapter requires an absolute source root")
        if route.target_os != "linux" or route.architecture != "x86_64":
            raise AdapterError("QtBase QtCore is reviewed only for Linux x86-64")
        # These routes produce native-compatible x86-64 Linux tools. Avoid
        # CMAKE_SYSTEM_NAME so Qt can build and execute its exact-source host
        # generators with the pinned route compiler rather than relying on an
        # unpinned host Qt installation.
        return (
            (
                "cmake",
                "-S",
                ".",
                "-B",
                "fidb-build",
                "-G",
                "Ninja",
                "-DBUILD_SHARED_LIBS=OFF",
                "-DQT_BUILD_SUBMODULES=Core",
                "-DQT_BUILD_TESTS=OFF",
                "-DQT_BUILD_EXAMPLES=OFF",
                "-DQT_BUILD_BENCHMARKS=OFF",
                "-DQT_BUILD_DOCS=OFF",
                "-DQT_BUILD_TOOLS_BY_DEFAULT=ON",
                # Configuration runs natively so Qt's exact-source generators
                # can execute, but target objects must never inherit optional
                # libraries from this host. Prefer Qt's pinned bundled copies
                # for dependencies it ships.
                "-DFEATURE_force_bundled_libs=ON",
                "-DFEATURE_system_pcre2=OFF",
                "-DFEATURE_system_zlib=OFF",
                "-DINPUT_doubleconversion=qt",
                # Do not let the native-compatible configure step discover
                # the host zstd package and then compile target objects
                # against headers absent from the pinned route toolchain.
                "-DFEATURE_zstd=OFF",
                "-DFEATURE_icu=OFF",
                "-DFEATURE_glib=OFF",
                "-DFEATURE_journald=OFF",
                "-DFEATURE_backtrace=OFF",
                "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
                "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
                f"-DCMAKE_C_COMPILER={compiler}",
                f"-DCMAKE_CXX_COMPILER={_cxx_compiler(route)}",
                f"-DCMAKE_AR={archiver}",
                f"-DCMAKE_RANLIB={ranlib}",
                f"-DCMAKE_C_FLAGS={flags}",
                f"-DCMAKE_CXX_FLAGS={flags}",
            ),
            (
                "cmake",
                "--build",
                "fidb-build",
                "--parallel",
                str(jobs),
                "--target",
                "Core",
            ),
        )
    if build_system in AUTOCONF_ADAPTERS:
        configure_options, make_targets = AUTOCONF_ADAPTERS[build_system]
        # curl 8.22's Autoconf probe incorrectly enables IPv6 with the oldest
        # reviewed llvm-mingw route even though its getaddrinfo declaration was
        # not detected.  The resulting curl_setup.h deliberately aborts every
        # compilation.  Keep the workaround bound to that exact compiler
        # authority; newer llvm-mingw routes pass the probe and retain IPv6.
        if (
            build_system == "curl-autoconf"
            and route.id == "windows-x86-64-llvm-mingw-clang-15"
        ):
            configure_options = (*configure_options, "--disable-ipv6")
        commands = [
            (
                "sh",
                "configure",
                f"--host={_configure_host(route)}",
                *configure_options,
            ),
        ]
        if build_system == "readline-autoconf" and route.target_os == "windows":
            # Readline 8.3 declares an otherwise-unused POSIX winsize tag in
            # two MinGW objects without defining it. Map that opaque tag to a
            # real Windows console struct for only those objects; their Win32
            # branches do not dereference it.
            commands.append(
                (
                    "make",
                    "terminal.o",
                    "rltty.o",
                    (
                        f"CFLAGS={flags} -include windows.h "
                        "-Dwinsize=_CONSOLE_SCREEN_BUFFER_INFO"
                    ),
                )
            )
        if build_system == "freetype-autoconf" and route.target_os == "windows":
            # Wine can make Autoconf believe the Windows target compiler is
            # native.  FreeType then uses it for the host-only `apinames`
            # generator and applies the target treatment flags; older
            # llvm-mingw stack-protector builds consequently require a target
            # DLL at generator run time.  Keep the library treatment intact,
            # but force this one build-time generator back onto the host.
            make_targets = (
                *make_targets,
                "CCexe=/usr/bin/cc",
                "CCexe_CFLAGS=",
                "CCexe_LDFLAGS=",
                "E_BUILD=",
            )
        commands.append(("make", f"-j{jobs}", *make_targets))
        if build_system == "libiconv-autoconf":
            # The top-level build copies the bundled charset archive into
            # lib/ while retaining the byte-identical libtool output. Keep
            # one canonical copy so archive discovery remains unambiguous.
            commands.append(("cmake", "-E", "remove", "lib/libcharset.a"))
        return tuple(commands)
    if build_system in CMAKE_ADAPTERS:
        project_options, targets = CMAKE_ADAPTERS[build_system]
        source = "src" if build_system == "boringssl-cmake" else "."
        if build_system == "opencl-loader-cmake":
            if source_root is None or not source_root.is_absolute():
                raise AdapterError(
                    "OpenCL loader adapter requires an absolute source root"
                )
            project_options = (
                *project_options,
                "-DOPENCL_ICD_LOADER_HEADERS_DIR="
                f"{source_root}/fidb-inputs/opencl-headers-2026.05.29",
            )
        if build_system == "protobuf-cmake":
            if source_root is None or not source_root.is_absolute():
                raise AdapterError("Protobuf adapter requires an absolute source root")
            project_options = (
                *project_options,
                "-DFETCHCONTENT_SOURCE_DIR_ABSL="
                f"{source_root}/fidb-inputs/abseil-cpp-20250512.1",
            )
        if build_system == "boringssl-cmake":
            if source_root is None or not source_root.is_absolute():
                raise AdapterError("BoringSSL adapter requires an absolute source root")
            project_options = (
                *project_options,
                f"-DGO_EXECUTABLE={source_root}/fidb-boringssl-go",
            )
        if build_system == "harfbuzz-cmake" and route.target_os == "windows":
            # HarfBuzz's CMake function probe reports POSIX mmap on llvm-mingw,
            # then selects that implementation instead of its native Windows
            # mapping path.  Pin the failed cross-probe off for Windows only.
            project_options = (*project_options, "-DHAVE_MMAP=OFF")
        if build_system == "libjpeg-turbo-cmake":
            if source_root is None or not source_root.is_absolute():
                raise AdapterError(
                    "libjpeg-turbo adapter requires an absolute source root"
                )
            project_options = (
                *project_options,
                f"-DCMAKE_INSTALL_PREFIX={source_root}/fidb-install",
            )
        if build_system == "libpng-cmake" and route.architecture == "powerpc":
            # The generic 32-bit PowerPC authority does not promise VSX.
            # libpng otherwise enables POWER7 intrinsics from the processor
            # name alone and fails before producing the portable baseline.
            project_options = (*project_options, "-DPNG_POWERPC_VSX=off")
        configure = (
            "cmake",
            "-S",
            source,
            "-B",
            "fidb-build",
            "-G",
            "Ninja",
            "-DBUILD_SHARED_LIBS=OFF",
            "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
            f"-DCMAKE_C_COMPILER={compiler}",
            f"-DCMAKE_CXX_COMPILER={_cxx_compiler(route)}",
            f"-DCMAKE_AR={archiver}",
            f"-DCMAKE_RANLIB={ranlib}",
            f"-DCMAKE_C_FLAGS={flags}",
            f"-DCMAKE_CXX_FLAGS={flags}",
            *_cmake_target_options(route),
            *project_options,
        )
        build = (
            "cmake",
            "--build",
            "fidb-build",
            "--parallel",
            str(jobs),
            "--target",
            *targets,
        )
        if build_system == "poppler-cmake":
            if source_root is None or not source_root.is_absolute():
                raise AdapterError("Poppler adapter requires an absolute source root")
            dependency_root = source_root / "fidb-deps"
            dependency_prefix = dependency_root / "poppler-prefix"
            freetype_source = source_root / "fidb-inputs/freetype-2.14.3"
            zlib_source = source_root / "fidb-inputs/zlib-1.3.1"
            freetype_build = dependency_root / "freetype-build"
            zlib_build = dependency_root / "zlib-build"
            font_configuration = {
                "android": "android",
                "windows": "win32",
            }.get(route.target_os, "generic")
            platform_probe_overrides: tuple[str, ...] = ()
            if route.target_os == "android" and route.architecture in {
                "arm",
                "i686",
            }:
                # Static-only CMake probes report fseek64 on 32-bit Bionic,
                # where that API is not declared. Use Poppler's stdio fallback.
                platform_probe_overrides = ("-DHAVE_FSEEK64=OFF",)
            elif route.target_os == "windows":
                # Static try-compiles cannot prove these POSIX functions are
                # linkable for llvm-mingw. Select Poppler's bundled shims.
                platform_probe_overrides = (
                    "-DHAVE_GMTIME_R=OFF",
                    "-DHAVE_LOCALTIME_R=OFF",
                    "-DHAVE_TIMEGM=OFF",
                    "-DHAVE_STRTOK_R=OFF",
                )
            zlib_configure = (
                "cmake",
                "-S",
                str(zlib_source),
                "-B",
                str(zlib_build),
                "-G",
                "Ninja",
                "-DZLIB_BUILD_EXAMPLES=OFF",
                "-DSKIP_INSTALL_FILES=ON",
                "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
                "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
                f"-DCMAKE_INSTALL_PREFIX={dependency_prefix}",
                f"-DCMAKE_C_COMPILER={compiler}",
                f"-DCMAKE_AR={archiver}",
                f"-DCMAKE_RANLIB={ranlib}",
                f"-DCMAKE_C_FLAGS={flags}",
                *_cmake_target_options(route),
            )
            return (
                (
                    "cmake",
                    "-E",
                    "make_directory",
                    str(dependency_prefix),
                    str(freetype_build),
                    str(zlib_build),
                ),
                (
                    "cmake",
                    "-E",
                    "chdir",
                    str(freetype_build),
                    "sh",
                    str(freetype_source / "configure"),
                    f"--host={_configure_host(route)}",
                    f"--prefix={dependency_prefix}",
                    "--libdir=" + str(dependency_prefix / "lib"),
                    "--disable-shared",
                    "--enable-static",
                    "--with-zlib=no",
                    "--with-bzip2=no",
                    "--with-png=no",
                    "--with-harfbuzz=no",
                    "--with-brotli=no",
                ),
                ("make", f"-j{jobs}", "-C", str(freetype_build), "all"),
                ("make", "-C", str(freetype_build), "install"),
                zlib_configure,
                (
                    "cmake",
                    "--build",
                    str(zlib_build),
                    "--parallel",
                    str(jobs),
                ),
                ("cmake", "--install", str(zlib_build)),
                (
                    *configure,
                    f"-DCMAKE_PREFIX_PATH={dependency_prefix}",
                    f"-DZLIB_ROOT={dependency_prefix}",
                    f"-DFREETYPE_LIBRARY={dependency_prefix}/lib/libfreetype.a",
                    "-DFREETYPE_INCLUDE_DIR_ft2build="
                    f"{dependency_prefix}/include/freetype2",
                    "-DFREETYPE_INCLUDE_DIR_freetype2="
                    f"{dependency_prefix}/include/freetype2",
                    f"-DFONT_CONFIGURATION={font_configuration}",
                    *platform_probe_overrides,
                ),
                build,
            )
        if build_system != "libpng-cmake":
            if build_system == "opencl-loader-cmake" and route.target_os == "windows":
                return (
                    configure,
                    build,
                    (
                        "cmake",
                        "-E",
                        "copy",
                        "fidb-build/OpenCL.a",
                        "fidb-build/libOpenCL.a",
                    ),
                )
            return (configure, build)
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("libpng adapter requires an absolute source root")
        zlib_source = source_root / "fidb-inputs/zlib-1.3.1"
        zlib_build = source_root / "fidb-deps/zlib-build"
        zlib_install = source_root / "fidb-deps/zlib-install"
        dependency_configure = (
            "cmake",
            "-S",
            str(zlib_source),
            "-B",
            str(zlib_build),
            "-G",
            "Ninja",
            "-DZLIB_BUILD_EXAMPLES=OFF",
            "-DSKIP_INSTALL_FILES=ON",
            "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
            "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY",
            f"-DCMAKE_INSTALL_PREFIX={zlib_install}",
            f"-DCMAKE_C_COMPILER={compiler}",
            f"-DCMAKE_AR={archiver}",
            f"-DCMAKE_RANLIB={ranlib}",
            f"-DCMAKE_C_FLAGS={flags}",
            *_cmake_target_options(route),
        )
        return (
            dependency_configure,
            (
                "cmake",
                "--build",
                str(zlib_build),
                "--parallel",
                str(jobs),
            ),
            ("cmake", "--install", str(zlib_build)),
            (*configure, f"-DZLIB_ROOT={zlib_install}"),
            build,
        )
    if build_system == "lz4-make":
        platform = ("TARGET_OS=Windows_NT",) if route.target_os == "windows" else ()
        return (
            (
                "make",
                f"-j{jobs}",
                "liblz4.a",
                f"CC={compiler}",
                f"CFLAGS={flags}",
                f"AR={archiver}",
                *platform,
            ),
        )
    if build_system == "zstd-make":
        platform = ("TARGET_SYSTEM=Windows_NT",) if route.target_os == "windows" else ()
        return (
            (
                "make",
                f"-j{jobs}",
                "-C",
                "lib",
                "BUILD_DIR=obj/fidb",
                "obj/fidb/static/libzstd.a",
                f"CC={compiler}",
                f"CFLAGS={flags}",
                f"AR={archiver}",
                *platform,
            ),
        )
    if build_system == "glib-meson":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("GLib adapter requires an absolute source root")
        commands: list[tuple[str, ...]] = []
        if route.target_os == "android":
            iconv_source = source_root / "fidb-inputs/libiconv-1.19"
            iconv_build = source_root / "fidb-deps/libiconv-build"
            iconv_install = source_root / "fidb-deps/libiconv-install"
            commands.extend(
                (
                    (
                        "cmake",
                        "-E",
                        "make_directory",
                        str(iconv_build),
                        str(iconv_install),
                    ),
                    (
                        "cmake",
                        "-E",
                        "chdir",
                        str(iconv_build),
                        "env",
                        f"CC={compiler}",
                        f"AR={archiver}",
                        f"RANLIB={ranlib}",
                        "sh",
                        str(iconv_source / "configure"),
                        f"--host={_configure_host(route)}",
                        f"--prefix={iconv_install}",
                        "--disable-shared",
                        "--enable-static",
                        "--disable-nls",
                    ),
                    ("make", f"-j{jobs}", "-C", str(iconv_build), "all"),
                    ("make", "-C", str(iconv_build), "install"),
                )
            )
        commands.extend(
            (
                (
                    "meson",
                    "setup",
                    "fidb-build",
                    "--cross-file",
                    str(source_root / "fidb-cross.ini"),
                    "--wrap-mode=forcefallback",
                    "--default-library=static",
                    "--buildtype=plain",
                    "-Db_lto=false",
                    "-Dtests=false",
                    "-Dinstalled_tests=false",
                    "-Ddocumentation=false",
                    "-Dintrospection=disabled",
                    "-Dman-pages=disabled",
                    "-Dnls=disabled",
                    "-Dlibmount=disabled",
                    "-Dselinux=disabled",
                    "-Dlibelf=disabled",
                    "-Dxattr=false",
                    "-Ddtrace=disabled",
                    "-Dsystemtap=disabled",
                    "-Dsysprof=disabled",
                    "-Dglib_debug=disabled",
                ),
                (
                    "meson",
                    "compile",
                    "-C",
                    "fidb-build",
                    "-j",
                    str(jobs),
                    "glib-2.0",
                    "gmodule-2.0",
                    "gobject-2.0",
                    "gio-2.0",
                ),
            )
        )
        return tuple(commands)
    if build_system == "gdk-pixbuf-meson":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("GdkPixbuf adapter requires an absolute source root")
        glib_source = source_root / "fidb-inputs/glib-2.88.3"
        glib_subproject = source_root / "subprojects/glib"
        return (
            (
                "cmake",
                "-E",
                "create_symlink",
                str(glib_source),
                str(glib_subproject),
            ),
            (
                "meson",
                "setup",
                "fidb-build",
                "--cross-file",
                str(source_root / "fidb-cross.ini"),
                "--wrap-mode=forcefallback",
                "--default-library=static",
                "--buildtype=plain",
                "-Db_lto=false",
                "-Dpng=disabled",
                "-Dtiff=disabled",
                "-Djpeg=disabled",
                "-Dgif=disabled",
                "-Dglycin=disabled",
                "-Dandroid=disabled",
                "-Dothers=disabled",
                "-Dbuiltin_loaders=none",
                "-Dintrospection=disabled",
                "-Ddocumentation=false",
                "-Dman=false",
                "-Dnative_windows_loaders=false",
                "-Dtests=false",
                "-Dinstalled_tests=false",
                "-Dgio_sniffing=false",
                "-Dthumbnailer=disabled",
                "-Dlegacy_xpm=disabled",
                "-Dglib:tests=false",
                "-Dglib:installed_tests=false",
                "-Dglib:documentation=false",
                "-Dglib:introspection=disabled",
                "-Dglib:man-pages=disabled",
                "-Dglib:nls=disabled",
                "-Dglib:libmount=disabled",
                "-Dglib:selinux=disabled",
                "-Dglib:libelf=disabled",
                "-Dglib:xattr=false",
                "-Dglib:dtrace=disabled",
                "-Dglib:systemtap=disabled",
                "-Dglib:sysprof=disabled",
                "-Dglib:glib_debug=disabled",
            ),
            (
                "meson",
                "compile",
                "-C",
                "fidb-build",
                "-j",
                str(jobs),
                "gdk_pixbuf-2.0",
            ),
        )
    if build_system == "pango-meson":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("Pango adapter requires an absolute source root")
        glib_source = source_root / "fidb-inputs/glib-2.88.3"
        harfbuzz_source = source_root / "fidb-inputs/harfbuzz-14.4.0"
        fribidi_source = source_root / "fidb-inputs/fribidi-1.0.16"
        return (
            (
                "cmake",
                "-E",
                "create_symlink",
                str(glib_source),
                str(source_root / "subprojects/glib"),
            ),
            (
                "cmake",
                "-E",
                "create_symlink",
                str(harfbuzz_source),
                str(source_root / "subprojects/harfbuzz"),
            ),
            (
                "cmake",
                "-E",
                "create_symlink",
                str(fribidi_source),
                str(source_root / "subprojects/fribidi"),
            ),
            (
                "meson",
                "setup",
                "fidb-build",
                "--cross-file",
                str(source_root / "fidb-cross.ini"),
                "--wrap-mode=forcefallback",
                "--default-library=static",
                "--buildtype=plain",
                "-Db_lto=false",
                "-Ddocumentation=false",
                "-Dman-pages=false",
                "-Dintrospection=disabled",
                "-Dbuild-testsuite=false",
                "-Dbuild-examples=false",
                "-Dfontconfig=disabled",
                "-Dfreetype=disabled",
                "-Dcairo=disabled",
                "-Dxft=disabled",
                "-Dlibthai=disabled",
                "-Dsysprof=disabled",
                "-Dglib:tests=false",
                "-Dglib:installed_tests=false",
                "-Dglib:documentation=false",
                "-Dglib:introspection=disabled",
                "-Dglib:man-pages=disabled",
                "-Dglib:nls=disabled",
                "-Dglib:libmount=disabled",
                "-Dglib:selinux=disabled",
                "-Dglib:libelf=disabled",
                "-Dglib:xattr=false",
                "-Dglib:dtrace=disabled",
                "-Dglib:systemtap=disabled",
                "-Dglib:sysprof=disabled",
                "-Dglib:glib_debug=disabled",
                "-Dharfbuzz:cairo=disabled",
                "-Dharfbuzz:docs=disabled",
                "-Dharfbuzz:utilities=disabled",
                "-Dharfbuzz:tests=disabled",
                "-Dharfbuzz:freetype=disabled",
                "-Dharfbuzz:glib=disabled",
                "-Dharfbuzz:gobject=disabled",
                "-Dharfbuzz:icu=disabled",
                "-Dharfbuzz:introspection=disabled",
                "-Dfribidi:docs=false",
                "-Dfribidi:tests=false",
            ),
            (
                "meson",
                "compile",
                "-C",
                "fidb-build",
                "-j",
                str(jobs),
                "pango-1.0",
            ),
        )
    if build_system == "libdbus-meson":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("libdbus adapter requires an absolute source root")
        return (
            (
                "meson",
                "setup",
                "fidb-build",
                "--cross-file",
                str(source_root / "fidb-cross.ini"),
                "--wrap-mode=nodownload",
                "--default-library=static",
                "--buildtype=plain",
                "-Db_lto=false",
                "-Dmessage_bus=false",
                "-Dtools=false",
                "-Dmodular_tests=disabled",
                "-Dintrusive_tests=false",
                "-Dinstalled_tests=false",
                "-Dapparmor=disabled",
                "-Dselinux=disabled",
                "-Dsystemd=disabled",
                "-Dlibaudit=disabled",
                "-Dvalgrind=disabled",
                "-Dx11_autolaunch=disabled",
                "-Dxml_docs=disabled",
                "-Ddoxygen_docs=disabled",
                "-Dducktype_docs=disabled",
                "-Dqt_help=disabled",
                "-Dtraditional_activation=false",
                "-Duser_session=false",
                "-Dstats=false",
            ),
            (
                "meson",
                "compile",
                "-C",
                "fidb-build",
                "-j",
                str(jobs),
                "dbus-1",
            ),
        )
    if build_system == "fontconfig-meson":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("Fontconfig adapter requires an absolute source root")
        dependency_root = source_root / "fidb-deps"
        dependency_prefix = dependency_root / "fontconfig-prefix"
        gperf_prefix = dependency_root / "gperf-host"
        gperf_source = source_root / "fidb-inputs/gperf-3.3"
        freetype_source = source_root / "fidb-inputs/freetype-2.14.3"
        expat_source = source_root / "fidb-inputs/expat-2.8.4"
        gperf_build = dependency_root / "gperf-build"
        freetype_build = dependency_root / "freetype-build"
        expat_build = dependency_root / "expat-build"
        pkg_config_libdir = f"{dependency_prefix}/lib/pkgconfig"
        host_environment = (
            "env",
            "CC=/usr/bin/cc",
            "CXX=/usr/bin/c++",
            "AR=/usr/bin/ar",
            "RANLIB=/usr/bin/ranlib",
        )
        dependency_environment = (
            "env",
            f"PATH={gperf_prefix}/bin:/usr/bin:/bin",
            f"PKG_CONFIG_LIBDIR={pkg_config_libdir}",
            "PKG_CONFIG_PATH=",
            "PKG_CONFIG_SYSROOT_DIR=",
        )
        return (
            (
                "cmake",
                "-E",
                "make_directory",
                str(dependency_prefix),
                str(gperf_prefix),
                str(gperf_build),
                str(freetype_build),
                str(expat_build),
            ),
            (
                "cmake",
                "-E",
                "chdir",
                str(gperf_build),
                *host_environment,
                "sh",
                str(gperf_source / "configure"),
                f"--prefix={gperf_prefix}",
            ),
            (*host_environment, "make", f"-j{jobs}", "-C", str(gperf_build)),
            (*host_environment, "make", "-C", str(gperf_build), "install"),
            (
                "cmake",
                "-E",
                "chdir",
                str(freetype_build),
                "sh",
                str(freetype_source / "configure"),
                f"--host={_configure_host(route)}",
                f"--prefix={dependency_prefix}",
                "--libdir=" + str(dependency_prefix / "lib"),
                "--disable-shared",
                "--enable-static",
                "--with-zlib=no",
                "--with-bzip2=no",
                "--with-png=no",
                "--with-harfbuzz=no",
                "--with-brotli=no",
            ),
            ("make", f"-j{jobs}", "-C", str(freetype_build), "all"),
            ("make", "-C", str(freetype_build), "install"),
            (
                "cmake",
                "-E",
                "chdir",
                str(expat_build),
                "sh",
                str(expat_source / "configure"),
                f"--host={_configure_host(route)}",
                f"--prefix={dependency_prefix}",
                "--libdir=" + str(dependency_prefix / "lib"),
                "--disable-shared",
                "--enable-static",
                "--without-xmlwf",
                "--without-examples",
                "--without-tests",
                "--without-docbook",
            ),
            ("make", f"-j{jobs}", "-C", str(expat_build), "all"),
            ("make", "-C", str(expat_build), "install"),
            (
                *dependency_environment,
                "meson",
                "setup",
                "fidb-build",
                "--cross-file",
                str(source_root / "fidb-cross.ini"),
                "--wrap-mode=nodownload",
                "--default-library=static",
                "--buildtype=plain",
                "--prefix=/usr",
                "--libdir=lib",
                "-Db_lto=false",
                "-Dtests=disabled",
                "-Dtests-bwrap=disabled",
                "-Dtests-external-fonts=disabled",
                "-Dtools=disabled",
                "-Ddoc=disabled",
                "-Ddoc-txt=disabled",
                "-Ddoc-man=disabled",
                "-Ddoc-pdf=disabled",
                "-Ddoc-html=disabled",
                "-Dnls=disabled",
                "-Dcache-build=disabled",
                "-Diconv=disabled",
                "-Dxml-backend=expat",
                "-Dfontations=disabled",
            ),
            (
                "meson",
                "compile",
                "-C",
                "fidb-build",
                "-j",
                str(jobs),
                "fontconfig",
            ),
        )
    if build_system == "cairo-meson":
        if source_root is None or not source_root.is_absolute():
            raise AdapterError("Cairo adapter requires an absolute source root")
        dependency_root = source_root / "fidb-deps"
        dependency_prefix = dependency_root / "cairo-prefix"
        pixman_source = source_root / "fidb-inputs/pixman-0.46.4"
        pixman_build = dependency_root / "pixman-build"
        pkg_config_libdir = f"{dependency_prefix}/lib/pkgconfig"
        dependency_environment = (
            "env",
            f"PKG_CONFIG_LIBDIR={pkg_config_libdir}",
            "PKG_CONFIG_PATH=",
            "PKG_CONFIG_SYSROOT_DIR=",
        )
        # GCC 12.3 for the qualified SH4 route crashes in its split1 RTL pass
        # while compiling Pixman's fast path at -Os. Pixman is a build-only
        # dependency here: its objects are not included in the emitted Cairo
        # archive. Build that dependency at -O2 on this one route while
        # preserving the requested -Os treatment for Cairo itself.
        pixman_flags = compiler_flags
        if route.id == "linux-sh32-gcc-12" and "-Os" in compiler_flags:
            pixman_flags = tuple(
                "-O2" if flag == "-Os" else flag for flag in compiler_flags
            )
        pixman_flag_option = (
            (f"-Dc_args={' '.join(pixman_flags)}",)
            if pixman_flags != compiler_flags
            else ()
        )
        return (
            (
                "cmake",
                "-E",
                "make_directory",
                str(dependency_prefix),
                str(pixman_build),
            ),
            (
                "meson",
                "setup",
                str(pixman_build),
                str(pixman_source),
                "--cross-file",
                str(source_root / "fidb-cross.ini"),
                "--wrap-mode=nodownload",
                "--default-library=static",
                "--buildtype=plain",
                f"--prefix={dependency_prefix}",
                "--libdir=lib",
                "-Db_lto=false",
                *pixman_flag_option,
                "-Dtests=disabled",
                "-Ddemos=disabled",
                "-Dgtk=disabled",
                "-Dlibpng=disabled",
                "-Dopenmp=disabled",
                "-Darm-simd=disabled",
                "-Dneon=disabled",
                "-Da64-neon=disabled",
                "-Dgnu-inline-asm=disabled",
            ),
            (
                "meson",
                "compile",
                "-C",
                str(pixman_build),
                "-j",
                str(jobs),
                "pixman-1",
            ),
            ("meson", "install", "-C", str(pixman_build)),
            (
                *dependency_environment,
                "meson",
                "setup",
                "fidb-build",
                "--cross-file",
                str(source_root / "fidb-cross.ini"),
                "--wrap-mode=nodownload",
                "--default-library=static",
                "--buildtype=plain",
                "-Db_lto=false",
                "-Dtests=disabled",
                "-Dgtk_doc=false",
                "-Dpng=disabled",
                "-Dzlib=disabled",
                "-Dfontconfig=disabled",
                "-Dfreetype=disabled",
                "-Dxlib=disabled",
                "-Dxcb=disabled",
                "-Dxlib-xcb=disabled",
                "-Dquartz=disabled",
                "-Ddwrite=disabled",
                "-Dtee=disabled",
                "-Dglib=disabled",
                "-Dspectre=disabled",
                "-Dsymbol-lookup=disabled",
                "-Dlzo=disabled",
                "-Dgtk2-utils=disabled",
            ),
            (
                "meson",
                "compile",
                "-C",
                "fidb-build",
                "-j",
                str(jobs),
                "cairo",
            ),
        )
    raise AdapterError(
        f"detected build system {build_system!r} has no implemented adapter"
    )


def build_environment(
    build_system: str,
    *,
    route: Route,
    compiler_flags: tuple[str, ...],
) -> dict[str, str]:
    if (
        build_system
        not in {
            "autoconf",
            "openssl-configure",
            "glib-meson",
            "gdk-pixbuf-meson",
            "pango-meson",
            "libdbus-meson",
            "fontconfig-meson",
            "cairo-meson",
        }
        and not build_system.endswith("-autoconf")
        and build_system not in CMAKE_ADAPTERS
        and build_system not in {"musl-cross", "perl-native", "qtbase-cmake"}
    ):
        return {}
    environment = {
        "CC": tool_text(route.compiler),
        "AR": tool_text(route.archiver),
        "RANLIB": tool_text(route.ranlib),
        "CFLAGS": " ".join(compiler_flags),
    }
    if build_system in CMAKE_ADAPTERS:
        environment["CXX"] = _cxx_compiler(route)
        environment["CXXFLAGS"] = " ".join(compiler_flags)
    if build_system == "qtbase-cmake":
        environment["CXX"] = _cxx_compiler(route)
        environment["CXXFLAGS"] = " ".join(compiler_flags)
    if build_system in {
        "glib-meson",
        "gdk-pixbuf-meson",
        "pango-meson",
        "libdbus-meson",
        "fontconfig-meson",
        "cairo-meson",
    }:
        environment["CXX"] = _cxx_compiler(route)
        environment["CXXFLAGS"] = " ".join(compiler_flags)
        environment["CC_FOR_BUILD"] = "/usr/bin/cc"
        environment["CXX_FOR_BUILD"] = "/usr/bin/c++"
    if build_system == "gmp-autoconf":
        # GMP builds target-independent table/header generators during a cross
        # build. Its fallback can incorrectly reuse CC and then attempt to run
        # a Windows target executable on the Linux build host.
        environment["CC_FOR_BUILD"] = "/usr/bin/cc"
    if build_system in {"krb5-autoconf", "e2fsprogs-comerr-autoconf"}:
        environment["BUILD_CC"] = "/usr/bin/cc"
    if build_system == "gettext-autoconf":
        environment["CXX"] = _cxx_compiler(route)
    if route.target_os == "android":
        ndk_root = _android_ndk_root(route)
        ndk_bin = ndk_root / "toolchains/llvm/prebuilt/linux-x86_64/bin"
        environment["ANDROID_NDK_ROOT"] = str(ndk_root)
        environment["PATH"] = f"{ndk_bin}:/usr/bin:/bin"
        if build_system == "libedit-autoconf":
            # Android uses a 32-bit Unicode wchar_t but does not advertise the
            # optional ISO 10646 conformance macro expected by libedit. Its
            # BSD-derived vis implementation also expects NBBY, which Android
            # deliberately does not expose through sys/param.h.
            environment["CFLAGS"] = (
                f'{environment["CFLAGS"]} -D__STDC_ISO_10646__=201103L -DNBBY=8'
            ).strip()
    elif route.target_os == "windows":
        toolchain_bin = Path(route.compiler[0]).parent
        target_runtime_bin = toolchain_bin.parent / _configure_host(route) / "bin"
        environment["PATH"] = f"{toolchain_bin}:/usr/bin:/bin"
        # Stack-protected target executables use libssp-0.dll.  Autoconf and
        # dependency builds execute some of those target probes through Wine;
        # expose the runtime shipped by the same pinned LLVM-MinGW toolchain
        # instead of relying on a host-global Wine installation.
        environment["WINEPATH"] = str(target_runtime_bin)
        environment["WINDRES"] = str(toolchain_bin / "x86_64-w64-mingw32-windres")
    return environment


def linked_output_command(
    *,
    route: Route,
    treatment: Treatment,
    archives: tuple[Path, ...],
    output: Path,
) -> tuple[str, ...]:
    """Return the fixed route adapter for materialising a linked library image."""
    if route.target_os not in {"linux", "android"}:
        raise AdapterError(
            f"no linked-output adapter in the ELF PoC for {route.target_os!r}"
        )
    command = [*route.compiler, *treatment.flags_for(route)]
    command.extend(("-shared", "-nostdlib", "-Wl,--whole-archive"))
    command.extend(str(archive) for archive in archives)
    command.append("-Wl,--no-whole-archive")
    if treatment.factor == "linker_transformation":
        command.append("-Wl,--gc-sections")
    command.extend(("-o", str(output)))
    return tuple(command)


def find_static_archives(
    source_root: Path, expected_names: tuple[str, ...]
) -> tuple[Path, ...]:
    archives = []
    for name in expected_names:
        matches = sorted(path for path in source_root.rglob(name) if path.is_file())
        if len(matches) != 1:
            raise AdapterError(
                f"expected exactly one {name!r} under {source_root}, found {matches}"
            )
        archives.append(matches[0])
    return tuple(archives)


def copy_pristine_source(source_root: Path, destination: Path) -> Path:
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source_root, destination)
    return destination
