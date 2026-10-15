import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from fidb_poc.cell_runner import CellAuthorityResolver
from fidb_poc.config import load_configuration, select_configuration
from fidb_poc.fid_build_policy import load_fid_build_policy
from fidb_poc.plan_request import resolve_plan
from fidb_poc.validation_analysis import (
    FID_BUILD_ANALYSIS_POLICY,
    FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
    FID_BUILD_RECOVERY_ANALYSIS_POLICY,
    GHIDRA_DEFAULT_DIAGNOSTIC_POLICY,
    GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY,
)


class FidBuildPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project_root = Path(__file__).resolve().parents[1]
        configuration = load_configuration(
            cls.project_root / "worker.toml", request_override=("protobuf@36.1",)
        )
        cls.configuration = select_configuration(
            configuration,
            route_ids=("linux-mips32-be-gcc",),
            treatment_ids=("optimization_o0",),
            profile=None,
        )

    def _write_authority(self, root: Path, *, enabled: bool = True) -> Path:
        path = root / "performance/fid-build-analysis.toml"
        path.parent.mkdir(parents=True)
        path.write_text(
            'schema_version = "fidb-fid-build-policy/v4"\n'
            'default_analysis_policy = "ghidra-fid-safe-analysis-v1"\n'
            'default_diagnostic_policy = "ghidra-default-diagnostics-v1"\n\n'
            "[[rule]]\n"
            'id = "protobuf-mips-relocatable-exception-analysis-v1"\n'
            f"enabled = {str(enabled).lower()}\n"
            'libraries = ["protobuf"]\n'
            'route_prefixes = ["linux-mips32-be-", "linux-mips32-le-"]\n'
            'artifact_shapes = ["static-archive-members"]\n'
            "analysis_policy = "
            '"ghidra-fid-safe-relocatable-gcc-exception-disabled-v1"\n'
            'diagnostic_policy = "ghidra-lsda-burst-20-per-minute-v1"\n\n'
            "[[object_override]]\n"
            'id = "disabled-test-object"\n'
            "enabled = false\n"
            'libraries = ["protobuf"]\n'
            'routes = ["linux-mips32-be-gcc"]\n'
            'treatments = ["optimization_o0"]\n'
            'artifact_shapes = ["static-archive-members"]\n'
            f'source_sha256 = "{self.configuration.libraries[0].sha256}"\n'
            'object_name = "0002-parser.cc.o"\n'
            f'observed_object_sha256s = ["{"0" * 64}"]\n'
            "analysis_policy = "
            '"ghidra-fid-safe-relocatable-gcc-exception-disabled-v1"\n'
            "progress_stall_seconds = 600\n"
            'reason = "test-only disabled object override"\n',
            encoding="utf-8",
        )
        return path

    def test_enabled_rule_selects_bounded_mips_relocatable_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_authority(root)
            authority = load_fid_build_policy(root)
            selection = authority.select(
                self.configuration.libraries[0],
                self.configuration.routes[0],
                self.configuration.treatments[0],
            )

        self.assertEqual(
            selection.analysis_policy,
            FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
        )
        self.assertEqual(
            selection.diagnostic_policy, GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY
        )
        self.assertEqual(
            selection.rule_id, "protobuf-mips-relocatable-exception-analysis-v1"
        )
        self.assertEqual(len(selection.authority_sha256), 64)

    def test_disabled_rule_preserves_canonical_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_authority(root, enabled=False)
            authority = load_fid_build_policy(root)
            selection = authority.select(
                self.configuration.libraries[0],
                self.configuration.routes[0],
                self.configuration.treatments[0],
            )

        self.assertEqual(selection.rule_id, "default")
        self.assertEqual(selection.analysis_policy, FID_BUILD_ANALYSIS_POLICY)
        self.assertEqual(selection.diagnostic_policy, GHIDRA_DEFAULT_DIAGNOSTIC_POLICY)

    def test_authority_rejects_unknown_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = self._write_authority(root)
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "ghidra-lsda-burst-20-per-minute-v1", "unreviewed"
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "unsupported"):
                load_fid_build_policy(root)

    def test_authority_rejects_unbounded_object_stall_allowance(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = self._write_authority(root)
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "progress_stall_seconds = 600",
                    "progress_stall_seconds = 7201",
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "must be 1-7200"):
                load_fid_build_policy(root)

    def test_checked_in_authority_bounds_mips_logs_without_changing_analysis(self):
        authority = load_fid_build_policy(self.project_root)
        selection = authority.select(
            self.configuration.libraries[0],
            self.configuration.routes[0],
            self.configuration.treatments[0],
        )

        self.assertEqual(selection.rule_id, "protobuf-mips-lsda-diagnostic-bound-v1")
        self.assertEqual(selection.analysis_policy, FID_BUILD_ANALYSIS_POLICY)
        self.assertEqual(
            selection.diagnostic_policy, GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY
        )
        self.assertEqual(
            {item.object_name for item in selection.object_overrides},
            {
                "0001-parser.cc.o",
                "0002-parser.cc.o",
                "descriptor.cc.o",
                "descriptor_database.cc.o",
                "generated_message_reflection.cc.o",
                "message.cc.o",
                "message_differencer.cc.o",
            },
        )
        descriptor = next(
            item
            for item in selection.object_overrides
            if item.object_name == "descriptor.cc.o"
        )
        self.assertEqual(descriptor.progress_stall_seconds, 1500)

    def test_checked_in_harfbuzz_mips_policy_records_object_progress(self):
        authority = load_fid_build_policy(self.project_root)
        configuration = select_configuration(
            load_configuration(
                self.project_root / "worker.toml",
                request_override=("harfbuzz@14.4.0",),
            ),
            route_ids=("linux-mips32-be-gcc",),
            treatment_ids=("optimization_o0",),
            profile=None,
        )

        selection = authority.select(
            configuration.libraries[0],
            configuration.routes[0],
            configuration.treatments[0],
        )

        self.assertEqual(selection.rule_id, "harfbuzz-mips-object-progress-v1")
        self.assertEqual(selection.analysis_policy, FID_BUILD_ANALYSIS_POLICY)
        self.assertEqual(
            selection.diagnostic_policy, GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY
        )
        self.assertEqual(len(selection.object_overrides), 1)
        self.assertEqual(
            selection.object_overrides[0].object_name, "harfbuzz.cc.o"
        )
        self.assertEqual(
            selection.object_overrides[0].analysis_policy, FID_BUILD_ANALYSIS_POLICY
        )
        self.assertEqual(selection.object_overrides[0].progress_stall_seconds, 4800)

    def test_checked_in_poppler_superh_recovery_is_exact_object_scoped(self):
        authority = load_fid_build_policy(self.project_root)
        configuration = select_configuration(
            load_configuration(
                self.project_root / "worker.toml",
                request_override=("poppler@26.09.0",),
            ),
            route_ids=("linux-sh32-gcc",),
            treatment_ids=("frame_pointer_omitted",),
            profile=None,
        )

        selection = authority.select(
            configuration.libraries[0],
            configuration.routes[0],
            configuration.treatments[0],
        )

        self.assertEqual(selection.rule_id, "poppler-superh-object-progress-v1")
        self.assertEqual(selection.analysis_policy, FID_BUILD_ANALYSIS_POLICY)
        self.assertEqual(
            selection.diagnostic_policy, GHIDRA_LSDA_BURST_DIAGNOSTIC_POLICY
        )
        self.assertEqual(len(selection.object_overrides), 1)
        override = selection.object_overrides[0]
        self.assertEqual(override.object_name, "GfxFont.cc.o")
        self.assertEqual(
            override.analysis_policy, FID_BUILD_RECOVERY_ANALYSIS_POLICY
        )
        self.assertEqual(override.progress_stall_seconds, 600)

    def test_checked_in_object_override_is_treatment_specific(self):
        authority = load_fid_build_policy(self.project_root)
        configuration = select_configuration(
            load_configuration(
                self.project_root / "worker.toml",
                request_override=("protobuf@36.1",),
            ),
            route_ids=("linux-mips32-be-gcc",),
            treatment_ids=("optimization_o3",),
            profile=None,
        )
        selection = authority.select(
            configuration.libraries[0],
            configuration.routes[0],
            configuration.treatments[0],
        )

        self.assertEqual(selection.object_overrides, ())

    def test_checked_in_little_endian_o0_parser_overrides_are_distinct(self):
        authority = load_fid_build_policy(self.project_root)
        configuration = select_configuration(
            load_configuration(
                self.project_root / "worker.toml",
                request_override=("protobuf@36.1",),
            ),
            route_ids=("linux-mips32-le-gcc",),
            treatment_ids=("optimization_o0",),
            profile=None,
        )
        selection = authority.select(
            configuration.libraries[0],
            configuration.routes[0],
            configuration.treatments[0],
        )

        self.assertEqual(
            {item.object_name for item in selection.object_overrides},
            {
                "0001-parser.cc.o",
                "0002-parser.cc.o",
                "descriptor.cc.o",
                "descriptor.pb.cc.o",
                "extension_set.cc.o",
                "generated_message_reflection.cc.o",
                "generated_message_tctable_lite.cc.o",
                "message.cc.o",
                "message_differencer.cc.o",
                "printer.cc.o",
                "text_format.cc.o",
                "unparser.cc.o",
                "untyped_message.cc.o",
                "wire_format.cc.o",
            },
        )
        self.assertTrue(
            all(
                item.analysis_policy
                == FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY
                for item in selection.object_overrides
            )
        )
        descriptor = next(
            item
            for item in selection.object_overrides
            if item.object_name == "descriptor.cc.o"
        )
        self.assertEqual(descriptor.progress_stall_seconds, 1500)
        descriptor_pb = next(
            item
            for item in selection.object_overrides
            if item.object_name == "descriptor.pb.cc.o"
        )
        self.assertEqual(descriptor_pb.progress_stall_seconds, 600)
        extension_set = next(
            item
            for item in selection.object_overrides
            if item.object_name == "extension_set.cc.o"
        )
        self.assertEqual(extension_set.progress_stall_seconds, 600)
        generated_message_reflection = next(
            item
            for item in selection.object_overrides
            if item.object_name == "generated_message_reflection.cc.o"
        )
        self.assertEqual(
            generated_message_reflection.progress_stall_seconds,
            600,
        )
        generated_message_tctable_lite = next(
            item
            for item in selection.object_overrides
            if item.object_name == "generated_message_tctable_lite.cc.o"
        )
        self.assertEqual(
            generated_message_tctable_lite.progress_stall_seconds,
            600,
        )
        message = next(
            item
            for item in selection.object_overrides
            if item.object_name == "message.cc.o"
        )
        self.assertEqual(message.progress_stall_seconds, 600)
        message_differencer = next(
            item
            for item in selection.object_overrides
            if item.object_name == "message_differencer.cc.o"
        )
        self.assertEqual(message_differencer.progress_stall_seconds, 600)
        printer = next(
            item
            for item in selection.object_overrides
            if item.object_name == "printer.cc.o"
        )
        self.assertEqual(printer.progress_stall_seconds, 600)
        text_format = next(
            item
            for item in selection.object_overrides
            if item.object_name == "text_format.cc.o"
        )
        self.assertEqual(text_format.progress_stall_seconds, 600)
        unparser = next(
            item
            for item in selection.object_overrides
            if item.object_name == "unparser.cc.o"
        )
        self.assertEqual(unparser.progress_stall_seconds, 600)
        untyped_message = next(
            item
            for item in selection.object_overrides
            if item.object_name == "untyped_message.cc.o"
        )
        self.assertEqual(untyped_message.progress_stall_seconds, 600)
        wire_format = next(
            item
            for item in selection.object_overrides
            if item.object_name == "wire_format.cc.o"
        )
        self.assertEqual(wire_format.progress_stall_seconds, 600)

    def test_object_override_is_bound_to_the_pinned_source_digest(self):
        authority = load_fid_build_policy(self.project_root)
        selection = authority.select(
            replace(self.configuration.libraries[0], sha256="0" * 64),
            self.configuration.routes[0],
            self.configuration.treatments[0],
        )

        self.assertEqual(selection.object_overrides, ())

    def test_checked_in_o2_override_is_exact_object_scoped(self):
        authority = load_fid_build_policy(self.project_root)
        configuration = select_configuration(
            load_configuration(
                self.project_root / "worker.toml",
                request_override=("protobuf@36.1",),
            ),
            route_ids=("linux-mips32-be-gcc",),
            treatment_ids=("baseline_o2",),
            profile=None,
        )
        selection = authority.select(
            configuration.libraries[0],
            configuration.routes[0],
            configuration.treatments[0],
        )

        self.assertEqual(len(selection.object_overrides), 1)
        self.assertEqual(
            selection.object_overrides[0].object_name,
            "descriptor.cc.o",
        )

    def test_production_tail_overrides_match_the_exact_cells(self):
        authority = load_fid_build_policy(self.project_root)
        plan = resolve_plan(
            self.project_root
            / "plans/materialized/canaries/c-protobuf-mips-production-tail-recovery.toml",
            self.project_root,
        )
        cells = {
            (cell["toolchain"]["route"], cell["build"]["treatment"]): cell
            for cell in plan["cells"]
        }
        resolver = CellAuthorityResolver(self.project_root)
        expected = (
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "0001-parser.cc.o",
                600,
            ),
            (
                "linux-mips32-be-gcc-13",
                "optimization_o0",
                "descriptor.cc.o",
                1500,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "0001-parser.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "descriptor.cc.o",
                1800,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "descriptor.pb.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "descriptor_database.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "extension_set.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "generated_message_reflection.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "descriptor.cc.o",
                1500,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "descriptor.pb.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "descriptor_database.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "extension_set.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "generated_message_reflection.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "generated_message_tctable_lite.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "generated_message_tctable_lite.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "message.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "message.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "message_differencer.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "message_differencer.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "printer.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "printer.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "text_format.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "text_format.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "unparser.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "unparser.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "untyped_message.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "optimization_o0",
                "wire_format.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "optimization_o0",
                "wire_format.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "stack_protector_strong",
                "descriptor.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-12",
                "frame_pointer_omitted",
                "descriptor.cc.o",
                600,
            ),
            (
                "linux-mips32-be-gcc-12",
                "optimization_o0",
                "descriptor.cc.o",
                1800,
            ),
            (
                "linux-mips32-be-gcc-12",
                "optimization_o0",
                "generated_message_tctable_lite.cc.o",
                600,
            ),
            (
                "linux-mips32-le-gcc-13",
                "frame_pointer_omitted",
                "descriptor.cc.o",
                600,
            ),
        )

        for route_id, treatment_id, object_name, stall_seconds in expected:
            with self.subTest(route=route_id, treatment=treatment_id):
                cell = cells[(route_id, treatment_id)]
                configuration, _compiler_id, _width = resolver.native_configuration(
                    cell,
                    "protobuf@36.1",
                    route_id,
                    treatment_id,
                )
                selection = authority.select(
                    configuration.libraries[0],
                    configuration.routes[0],
                    configuration.treatments[0],
                )
                matching = tuple(
                    item
                    for item in selection.object_overrides
                    if item.object_name == object_name
                )
                self.assertEqual(len(matching), 1)
                self.assertEqual(
                    matching[0].analysis_policy,
                    FID_BUILD_RELOCATABLE_GCC_EXCEPTION_DISABLED_POLICY,
                )
                self.assertEqual(matching[0].progress_stall_seconds, stall_seconds)


if __name__ == "__main__":
    unittest.main()
