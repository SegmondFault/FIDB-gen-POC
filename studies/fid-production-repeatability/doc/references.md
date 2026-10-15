# References and search boundary

## Official Ghidra documentation and source

The public source baseline reviewed for mechanism was Ghidra 12.1.3, one patch
release newer than the retained Ghidra 12.1.2 DEV runtime used in the pilot. The
source review provides mechanistic context; it is not a byte-level proof of the
measured installation.

- [Ghidra 12.1.3 release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.3_build)
- [Function ID documentation](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/doc/fid.xml)
- [`FidService`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/service/FidService.java)
- [`MessageDigestFidHasher`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/hash/MessageDigestFidHasher.java)
- [`FunctionBodyFunctionExtentGenerator`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/hash/FunctionBodyFunctionExtentGenerator.java)
- [`FunctionIDHeadlessPrescript`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/ghidra_scripts/FunctionIDHeadlessPrescript.java)
- [Developer guide: building FID databases](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/DevGuide.md#building-fid-databases)
- [Shipped FID production notes](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/data/building_fid.txt)
- [`IngestTask`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/plugin/IngestTask.java)
- [`FidServiceLibraryIngest`](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.3_build/Ghidra/Features/FunctionID/src/main/java/ghidra/feature/fid/service/FidServiceLibraryIngest.java)
- [Java 21 `HashMap` contract](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/HashMap.html)

The documentation and source support deterministic primitive hashing when the
analyzed `Program`, language/SLEIGH implementation and loaded instruction
skippers are fixed. They also show that the primitive consumes Ghidra's recovered
function body, and that parent/child relationships affect matching. No official
bit-for-bit reproducibility guarantee for `.fidb` or `.fidbf` was found.

## Direct and related public work

- Joren Vrancken, [Computing Ghidra Function ID Hashes](https://blog.nietaanraken.nl/posts/ghidra-function-id/).
  This independently reconstructs the FNV-1a calculation and shows dependencies
  on SLEIGH masks and register-space offsets.
- Henry Markarian, [Function Identification Threats in Embedded Systems](https://www.ideals.illinois.edu/items/131916),
  senior thesis, 2023. It builds FID databases across 30 zlib compilations and
  studies discrimination across compiler settings; it is a sensitivity study,
  not an identical-input repeatability study.
- Ghidra [issue 1532](https://github.com/NationalSecurityAgency/ghidra/issues/1532),
  [issue 2045](https://github.com/NationalSecurityAgency/ghidra/issues/2045), and
  [discussion 7515](https://github.com/NationalSecurityAgency/ghidra/discussions/7515).
  These provide field evidence for analysis-version and compiler/optimization
  sensitivity, not a controlled estimate of stochastic FID production.
- [Ghidra: Is Newer Always Better?](https://doi.org/10.14722/bar.2025.23003),
  BAR 2025. This measures Ghidra-version-dependent downstream analysis and code-
  similarity changes; it does not test repeated FID construction.
- Andriesse et al., [An In-Depth Analysis of Disassembly on Full-Scale x86/x64 Binaries](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/andriesse),
  USENIX Security 2016. Function recovery is materially harder than instruction
  recovery, which matters because FID hashes recovered bodies.
- Lamb and Zacchiroli, [Reproducible Builds](https://doi.org/10.1109/MS.2021.3073045),
  IEEE Software 2022, and LLVM's
  [deterministic-build guidance](https://blog.llvm.org/2019/11/deterministic-builds-with-clang-and-lld.html).
  These motivate separating time, paths, filesystem order, hash iteration,
  parallel completion and random seeds instead of calling every difference
  “random.”
- Kim et al., [Revisiting Binary Code Similarity Analysis](https://doi.org/10.1109/TSE.2022.3187689)
  and the public [BinKit matrix](https://github.com/SoftSec-KAIST/binkit).
  This is a methodological precedent for crossing compiler, optimization,
  architecture and analysis factors; it is not a FID repeatability result.

No public controlled study was found that repeatedly constructs the same Ghidra
FID database from identical object bytes while isolating JVM lifecycle, input
order, filesystem enumeration or analyzer concurrency. Failure to discover such
a study is not proof that none exists.

## Prior project studies

- [FIDB Sensitivity](https://github.com/SegmondFault/FIDB_Sensitivity) examines
  which controlled compiler, optimization, hardening and analysis changes alter
  hashes and truth coverage.
- The local `Mapping_The_Tail` study examines library popularity and longitudinal
  exact-FID churn, supporting prioritized coverage and refresh planning.
- The local C10 reference-form study compares archive and linked reference forms
  against a fixed truth/query set.

Those studies answer factor sensitivity, corpus prioritization and reference-form
quality. This study answers a different question: what changes when declared
inputs are held fixed and production is repeated?

## Local primary evidence

- [`fid-production-repeatability-study.md`](../../../docs/research/fid-production-repeatability-study.md)
- [`fid-production-repeatability-pilot-2026-10-03.md`](../../../docs/research/fid-production-repeatability-pilot-2026-10-03.md)
- [`fid-production-repeatability-pilot-2026-10-03.toml`](../../../benchmarks/fid-production-repeatability-pilot-2026-10-03.toml)
- [`c10-reference-form-comparison-v1.json`](../../../validation/evidence/c10-reference-form-comparison-v1.json)
  is the numerical authority for C10 rates. The explanatory
  [`C10_REFERENCE_FORM_FINDING.md`](../../../validation/C10_REFERENCE_FORM_FINDING.md)
  currently contains a known stale pre-rebind comparison-authority digest and is
  not used as the receipt authority.
- [`lane-databases.md`](../../../docs/architecture/lane-databases.md)
- [`ghidra_fid.py`](../../../src/fidb_poc/ghidra_fid.py)

The broad retrospective report includes additional retained audit evidence. Its
1,692-pair audit does not yet have a separately reviewed compact receipt, so it is
context rather than the primary publication evidence for this bounded pilot.
