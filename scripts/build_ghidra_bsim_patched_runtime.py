#!/usr/bin/env python3
"""Create the exact Ghidra 12.2 BSim cache-race-patched runtime."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_EXECUTION_MANIFEST_SHA256 = (
    "b581a28d54a37be54869d890fb0e30bf0c5b1596e565b468c0f366ef2965f0c6"
)
PATCHED_EXECUTION_MANIFEST_SHA256 = (
    "b1cda80627f471da993492212e576c6e6d717fc83a9b3642b1f3cc57c2318a85"
)
ORIGINAL_JAR_SHA256 = "9bf753732d1bee51d0be655cbbfb55095a21b4d4ff9ddc965ee5c4c57faf50df"
PATCHED_JAR_SHA256 = "537f4e462b524083bba237989ded7a3574aa25184bfc6c0442f7e774161aa132"
ORIGINAL_SOURCE_ZIP_SHA256 = (
    "b5e711ec47a280a62a406e38d1bcbe8349d1d42f93cb04df3a5ee2205220b697"
)
PATCHED_SOURCE_ZIP_SHA256 = (
    "4c678f475978278b0621850693b0503ffc5c0cc226ef2ad44568b0c439149ad0"
)
PATCH_SHA256 = "f771f91ac09f879aa7e706c7904511ce86788faff4ffb5a856b2e247495e6ebd"
JAVAC_SHA256 = "269e2dff1d0b1c34e2ea0a801b5456aaf19024ed3542f947b995fc3ec36a5ca9"
JAR_TOOL_SHA256 = "63ee6fd24a9a831d07f54f159fa15f4d5d8be7695ade0b14e25f69db5ff82246"
SOURCE_DATE_EPOCH = 1_704_067_200
SOURCE_ENTRIES = {
    "ghidra/program/database/data/SettingsDBAdapterV1.java": (
        "\tprivate void initNameMaps() throws IOException {",
        "\tprivate synchronized void initNameMaps() throws IOException {",
    ),
    "ghidra/program/database/data/CallingConventionDBAdapterV0.java": (
        "\tprivate void populateCache() throws IOException {",
        "\tprivate synchronized void populateCache() throws IOException {",
    ),
}
CLASS_ENTRIES = tuple(path.removesuffix(".java") + ".class" for path in SOURCE_ENTRIES)
METADATA = """FIDB BSim cache-race patch for Ghidra 12.2 PUBLIC

Purpose
-------
Synchronize the two lazy database-cache initializers implicated by retained
BSim signature-generation failures.  No signature algorithm, decompiler,
configuration, weights, or database bytes are changed.

Upstream source
---------------
Ghidra 12.2 PUBLIC, Apache License 2.0.
Original SoftwareModeling.jar SHA-256:
9bf753732d1bee51d0be655cbbfb55095a21b4d4ff9ddc965ee5c4c57faf50df

Changes
-------
ghidra.program.database.data.SettingsDBAdapterV1.initNameMaps:
  private -> private synchronized
ghidra.program.database.data.CallingConventionDBAdapterV0.populateCache:
  private -> private synchronized

Patched SoftwareModeling.jar SHA-256:
537f4e462b524083bba237989ded7a3574aa25184bfc6c0442f7e774161aa132
Patched SettingsDBAdapterV1.class SHA-256:
14975400e157bac19405e534b24e965568742540105dd34f9ec0debaa507ee04
Patched CallingConventionDBAdapterV0.class SHA-256:
ad3adc2b9ce09370f4320435371d2dd48ee9110ac0089c0640f633554371418d

The matching patched Java sources are embedded in SoftwareModeling-src.zip.
"""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _checked_file(path: Path, expected: str, label: str) -> Path:
    if path.is_symlink() or not path.is_file() or sha256_file(path) != expected:
        raise ValueError(f"{label} differs from the reviewed identity: {path}")
    return path


def _regular_tree_manifest_sha256(root: Path) -> tuple[str, int]:
    """Hash the exact regular-file tree with the campaign manifest contract."""

    lines: list[tuple[str, bytes]] = []
    for directory, directory_names, file_names in os.walk(root, followlinks=False):
        current = Path(directory)
        for name in (*directory_names, *file_names):
            path = current / name
            if path.is_symlink():
                raise ValueError(f"runtime tree contains a symlink: {path}")
        for name in file_names:
            path = current / name
            if not path.is_file():
                raise ValueError(f"runtime tree contains a special file: {path}")
            relative = path.relative_to(root).as_posix()
            line = f"{sha256_file(path)}  ./{relative}\n".encode("utf-8")
            lines.append((relative, line))
    payload = b"".join(line for _relative, line in sorted(lines))
    return hashlib.sha256(payload).hexdigest(), len(lines)


def _run(command: list[str], *, cwd: Path | None = None) -> None:
    subprocess.run(
        command,
        cwd=cwd,
        check=True,
        env={
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
            "SOURCE_DATE_EPOCH": str(SOURCE_DATE_EPOCH),
            "TZ": "Europe/Luxembourg",
        },
    )


def _classpath(runtime: Path) -> str:
    relative_paths = (
        "Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar",
        "Ghidra/Framework/DB/lib/DB.jar",
        "Ghidra/Framework/Utility/lib/Utility.jar",
        "Ghidra/Framework/Generic/lib/Generic.jar",
        "Ghidra/Framework/Generic/lib/commons-lang3-3.20.0.jar",
        "Ghidra/Framework/Generic/lib/guava-32.1.3-jre.jar",
        "Ghidra/Framework/Project/lib/Project.jar",
    )
    paths = [runtime / relative for relative in relative_paths]
    if any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError("reviewed Ghidra compiler class path is incomplete")
    return ":".join(str(path) for path in paths)


def _prepare_sources(source_zip: Path, source_root: Path) -> list[Path]:
    paths: list[Path] = []
    with zipfile.ZipFile(source_zip) as archive:
        for entry, (old, new) in SOURCE_ENTRIES.items():
            text = archive.read(entry).decode("utf-8")
            if text.count(old) != 1 or new in text:
                raise ValueError(f"Ghidra patch anchor differs: {entry}")
            path = source_root / entry
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text.replace(old, new), encoding="utf-8", newline="")
            os.utime(path, (SOURCE_DATE_EPOCH, SOURCE_DATE_EPOCH))
            paths.append(path)
    return paths


def build(source_runtime: Path, output_runtime: Path, java_home: Path) -> None:
    source_runtime = source_runtime.resolve()
    output_runtime = output_runtime.absolute()
    java_home = java_home.resolve()
    if output_runtime.exists() or output_runtime.is_symlink():
        raise ValueError(f"refusing to overwrite patched runtime: {output_runtime}")
    if source_runtime.is_symlink() or not source_runtime.is_dir():
        raise ValueError("source Ghidra runtime is unavailable or unsafe")
    patch = _checked_file(
        PROJECT_ROOT / "patches/ghidra-12.2-bsim-cache-race.patch",
        PATCH_SHA256,
        "reviewed Ghidra patch",
    )
    del patch
    jar_relative = Path("Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar")
    source_zip_relative = Path(
        "Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling-src.zip"
    )
    _checked_file(source_runtime / jar_relative, ORIGINAL_JAR_SHA256, "source JAR")
    _checked_file(
        source_runtime / source_zip_relative,
        ORIGINAL_SOURCE_ZIP_SHA256,
        "source archive",
    )
    source_manifest_sha256, source_file_count = _regular_tree_manifest_sha256(
        source_runtime
    )
    if (
        source_manifest_sha256 != SOURCE_EXECUTION_MANIFEST_SHA256
        or source_file_count != 5_324
    ):
        raise ValueError("source Ghidra runtime differs from the reviewed authority")
    javac = _checked_file(java_home / "bin/javac", JAVAC_SHA256, "javac")
    jar_tool = _checked_file(java_home / "bin/jar", JAR_TOOL_SHA256, "jar")
    output_runtime.parent.mkdir(parents=True, exist_ok=True)
    staging = output_runtime.parent / f".{output_runtime.name}.staging"
    if staging.exists() or staging.is_symlink():
        raise ValueError(f"patched-runtime staging path already exists: {staging}")
    with tempfile.TemporaryDirectory(prefix="fidb-ghidra-patch-") as temporary:
        temporary_root = Path(temporary)
        source_root = temporary_root / "src"
        classes_root = temporary_root / "classes"
        classes_root.mkdir()
        sources = _prepare_sources(source_runtime / source_zip_relative, source_root)
        _run(
            [
                str(javac),
                "-source",
                "21",
                "-target",
                "21",
                "-encoding",
                "UTF-8",
                "-cp",
                _classpath(source_runtime),
                "-d",
                str(classes_root),
                *(str(path) for path in sources),
            ]
        )
        for entry in CLASS_ENTRIES:
            os.utime(classes_root / entry, (SOURCE_DATE_EPOCH, SOURCE_DATE_EPOCH))
        _run(["/usr/bin/cp", "-a", "--reflink=auto", str(source_runtime), str(staging)])
        _run(
            [
                str(jar_tool),
                "--update",
                "--file",
                str(staging / jar_relative),
                *CLASS_ENTRIES,
            ],
            cwd=classes_root,
        )
        _run(
            [
                str(jar_tool),
                "--update",
                "--file",
                str(staging / source_zip_relative),
                *SOURCE_ENTRIES,
            ],
            cwd=source_root,
        )
    _checked_file(staging / jar_relative, PATCHED_JAR_SHA256, "patched JAR")
    _checked_file(
        staging / source_zip_relative,
        PATCHED_SOURCE_ZIP_SHA256,
        "patched source archive",
    )
    metadata = staging / "FIDB-BSIM-CACHE-RACE-PATCH.txt"
    metadata.write_text(METADATA, encoding="utf-8", newline="")
    patched_manifest_sha256, patched_file_count = _regular_tree_manifest_sha256(staging)
    if (
        patched_manifest_sha256 != PATCHED_EXECUTION_MANIFEST_SHA256
        or patched_file_count != 5_325
    ):
        raise ValueError("patched Ghidra runtime differs from the reviewed authority")
    os.replace(staging, output_runtime)
    print(f"patched_runtime={output_runtime}")
    print(f"software_modeling_jar_sha256={PATCHED_JAR_SHA256}")
    print(f"software_modeling_source_zip_sha256={PATCHED_SOURCE_ZIP_SHA256}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-runtime", required=True, type=Path)
    parser.add_argument("--output-runtime", required=True, type=Path)
    parser.add_argument("--java-home", required=True, type=Path)
    parser.add_argument("--execute", action="store_true")
    arguments = parser.parse_args()
    if not arguments.execute:
        parser.error("runtime creation requires --execute")
    build(arguments.source_runtime, arguments.output_runtime, arguments.java_home)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
