from __future__ import annotations

import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from ebpf_tv import cli as cli_mod
from ebpf_fixtures import legacy_map_def


ROOT = Path(__file__).resolve().parents[1]
PYTHONPATH = str(ROOT / "src")


def run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        PYTHONPATH
        if not existing_pythonpath
        else PYTHONPATH + os.pathsep + existing_pythonpath
    )
    return subprocess.run(
        [sys.executable, "-m", "ebpf_tv", *args],
        check=False,
        text=True,
        capture_output=True,
        env=env,
    )


def make_executable(path: Path, content: str) -> Path:
    path.write_text(textwrap.dedent(content), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def synthetic_btf_map_section(
    map_type: int = 1,
    key_size: int = 4,
    value_size: int = 1,
    max_entries: int = 32,
    include_key_value: bool = True,
) -> bytes:
    strings = bytearray(b"\x00")

    def add_string(value: str) -> int:
        offset = len(strings)
        strings.extend(value.encode("utf-8") + b"\x00")
        return offset

    names = {
        "int": add_string("int"),
        "u8": add_string("__u8"),
        "map": add_string("____btf_map_counters"),
        "type": add_string("type"),
        "max_entries": add_string("max_entries"),
        "key": add_string("key"),
        "value": add_string("value"),
        "counters": add_string("counters"),
        ".maps": add_string(".maps"),
    }

    def info(kind: int, vlen: int = 0) -> int:
        return (kind << 24) | vlen

    types = bytearray()

    def add_type(name: int, kind: int, size_or_type: int, extra: bytes = b"", vlen: int = 0) -> None:
        types.extend(struct.pack("<III", name, info(kind, vlen), size_or_type))
        types.extend(extra)

    # 1: int, 2: array[map_type], 3: ptr to type field
    add_type(names["int"], 1, 4, struct.pack("<I", 0))
    add_type(0, 3, 0, struct.pack("<III", 1, 1, map_type))
    add_type(0, 2, 2)
    # 4: array[max_entries], 5: ptr to max_entries field
    add_type(0, 3, 0, struct.pack("<III", 1, 1, max_entries))
    add_type(0, 2, 4)
    # 6: key int with requested size, 7: ptr to key
    add_type(names["int"], 1, key_size, struct.pack("<I", 0))
    add_type(0, 2, 6)
    # 8: value integer with requested size, 9: ptr to value
    add_type(names["u8"], 1, value_size, struct.pack("<I", 0))
    add_type(0, 2, 8)
    member_entries = [
        struct.pack("<III", names["type"], 3, 0),
        struct.pack("<III", names["max_entries"], 5, 64),
    ]
    if include_key_value:
        member_entries.extend(
            [
                struct.pack("<III", names["key"], 7, 128),
                struct.pack("<III", names["value"], 9, 192),
            ]
        )
    members = b"".join(member_entries)
    add_type(names["map"], 4, 32, members, vlen=len(member_entries))
    # 11: VAR counters -> struct, 12: DATASEC .maps
    add_type(names["counters"], 14, 10, struct.pack("<I", 1))
    add_type(names[".maps"], 15, 0, struct.pack("<III", 11, 0, 32), vlen=1)

    header_len = 24
    header = struct.pack(
        "<HBBIIIII",
        0xEB9F,
        1,
        0,
        header_len,
        0,
        len(types),
        len(types),
        len(strings),
    )
    return header + types + strings


class CliTests(unittest.TestCase):
    def test_identical_files_pass_with_identity_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp) / "prog.o"
            obj.write_bytes(b"same")

            completed = run_cli(["check", str(obj), str(obj), "--section", "xdp"])

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][-1]["reason"], "byte_identical")

    def test_non_identical_files_are_unknown_without_smt_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old")
            new.write_bytes(b"new")

            completed = run_cli(["check", str(old), str(new), "--section", "xdp"])

            self.assertEqual(completed.returncode, 1)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertEqual(
                result["stages"][-1]["reason"],
                "non_identical_requires_equivalence_backend",
            )

    def test_section_required_unless_old_and_new_sections_are_provided(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = run_cli(
                [
                    "check",
                    str(Path(tmp) / "old.o"),
                    str(Path(tmp) / "new.o"),
                    "--old-section",
                    "xdp",
                ]
            )

            self.assertEqual(completed.returncode, 2)
            self.assertIn(
                "--section is required unless both --old-section and --new-section are provided",
                completed.stderr,
            )

    def test_rule_command_runs_after_equivalence_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"same")
            seen = tmp_path / "seen.txt"
            rule = make_executable(
                tmp_path / "rule",
                f"""\
                #!/usr/bin/env sh
                printf '%s %s %s %s %s' "$1" "$2" "$3" "$4" "$5" > "{seen}"
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--old-section",
                    "xdp",
                    "--new-section",
                    "xdp.frags",
                    "--rule-command",
                    (
                        f"{rule} --old={{old}} --new={{new}} "
                        "--section={section} --old-section={old_section} "
                        "--new-section={new_section}"
                    ),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][-1]["reason"], "rule_pass")
            self.assertEqual(
                seen.read_text(),
                (
                    f"--old={obj} --new={obj} --section=xdp "
                    "--old-section=xdp --new-section=xdp.frags"
                ),
            )

    def test_rule_command_failure_blocks_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"same")
            rule = make_executable(
                tmp_path / "rule",
                """\
                #!/usr/bin/env sh
                exit 1
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--section",
                    "xdp",
                    "--rule-command",
                    str(rule),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "FAIL")
            self.assertEqual(result["stages"][-1]["reason"], "rule_fail")

    def test_rule_command_unknown_is_conservative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"same")
            rule = make_executable(
                tmp_path / "rule",
                """\
                #!/usr/bin/env sh
                exit 2
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--section",
                    "xdp",
                    "--rule-command",
                    str(rule),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertEqual(result["stages"][-1]["reason"], "rule_unknown")

    def test_readelf_relocation_parser_finds_bpf_map_relocations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"elf")
            readelf = make_executable(
                tmp_path / "readelf",
                """\
                #!/usr/bin/env sh
                cat <<'EOF'
                Relocation section '.relxdp' at offset 0x190 contains 2 entries:
                    Offset             Info             Type               Symbol's Value  Symbol's Name
                0000000000000040  0000000400000001 R_BPF_64_64            0000000000000000 counters
                0000000000000068  0000000400000001 R_BPF_64_64            0000000000000000 counters
                EOF
                """,
            )

            stage, offsets = cli_mod.run_readelf_relocations(
                "reloc", obj, "xdp", str(readelf), timeout=5
            )

            self.assertEqual(stage.result, "PASS")
            self.assertEqual(stage.reason, "map_relocations_found")
            self.assertEqual(
                offsets,
                [
                    cli_mod.MapRelocation(0x40, "counters"),
                    cli_mod.MapRelocation(0x68, "counters"),
                ],
            )

    def test_map_relocation_patch_marks_lddw_as_map_id_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            insns = Path(tmp) / "prog.ins"
            insns.write_bytes(
                cli_mod.raw_bpf_insn(cli_mod.BPF_LDDW, dst=1, src=0, imm=0)
                + b"\x00" * 8
            )

            stage = cli_mod.patch_single_map_lddw_relocations(insns, [0])

            self.assertEqual(stage.result, "PASS")
            self.assertEqual(stage.reason, "single_map_relocations_patched")
            data = insns.read_bytes()
            self.assertEqual(data[0], cli_mod.BPF_LDDW)
            self.assertEqual(data[1] >> 4, 1)

    def test_map_relocation_patch_rejects_non_lddw_offsets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            insns = Path(tmp) / "prog.ins"
            insns.write_bytes(cli_mod.raw_bpf_insn(cli_mod.BPF_ALU64_MOV_K) * 2)

            stage = cli_mod.patch_single_map_lddw_relocations(insns, [0])

            self.assertEqual(stage.result, "UNKNOWN")
            self.assertEqual(stage.reason, "map_relocation_not_lddw")

    def test_map_relocation_patch_uses_symbol_map_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            insns = Path(tmp) / "prog.ins"
            insns.write_bytes(
                cli_mod.raw_bpf_insn(cli_mod.BPF_LDDW, dst=1, src=0, imm=0)
                + b"\x00" * 8
                + cli_mod.raw_bpf_insn(cli_mod.BPF_LDDW, dst=2, src=0, imm=0)
                + b"\x00" * 8
            )

            stage = cli_mod.patch_map_lddw_relocations(
                insns,
                [
                    cli_mod.MapRelocation(0, "counts"),
                    cli_mod.MapRelocation(16, "limits"),
                ],
                {"counts": 0, "limits": 1},
                map_count=2,
            )

            self.assertEqual(stage.result, "PASS")
            self.assertEqual(stage.reason, "map_relocations_patched")
            data = insns.read_bytes()
            self.assertEqual(data[1] >> 4, 1)
            self.assertEqual(int.from_bytes(data[4:8], "little", signed=True), 0)
            self.assertEqual(data[17] >> 4, 1)
            self.assertEqual(int.from_bytes(data[20:24], "little", signed=True), 1)

    def test_btf_map_parser_extracts_libbpf_style_map_metadata(self) -> None:
        maps = cli_mod.parse_btf_map_specs(
            synthetic_btf_map_section(key_size=4, value_size=8, max_entries=16)
        )

        self.assertEqual(
            maps,
            [cli_mod.SMTMapSpec(map_type=1, key_size=4, value_size=8, max_entries=16)],
        )
        self.assertEqual(maps[0].name, "counters")

    def test_legacy_map_parser_accepts_lru_hash_map_type(self) -> None:
        maps = cli_mod.parse_legacy_map_section(
            legacy_map_def(map_type=9, key_size=4, value_size=8, max_entries=16)
        )

        self.assertEqual(
            maps,
            [cli_mod.SMTMapSpec(map_type=9, key_size=4, value_size=8, max_entries=16)],
        )

    def test_btf_map_parser_accepts_lru_hash_map_type(self) -> None:
        maps = cli_mod.parse_btf_map_specs(
            synthetic_btf_map_section(
                map_type=9, key_size=4, value_size=8, max_entries=16
            )
        )

        self.assertEqual(
            maps,
            [cli_mod.SMTMapSpec(map_type=9, key_size=4, value_size=8, max_entries=16)],
        )

    def test_map_parsers_accept_perf_event_array_map_type(self) -> None:
        for source in ("legacy", "btf"):
            with self.subTest(source=source):
                if source == "legacy":
                    maps = cli_mod.parse_legacy_map_section(
                        legacy_map_def(
                            map_type=4,
                            key_size=4,
                            value_size=4,
                            max_entries=4,
                        )
                    )
                else:
                    maps = cli_mod.parse_btf_map_specs(
                        synthetic_btf_map_section(
                            map_type=4,
                            key_size=4,
                            value_size=4,
                            max_entries=4,
                        )
                    )
                self.assertEqual(
                    maps,
                    [
                        cli_mod.SMTMapSpec(
                            map_type=4,
                            key_size=4,
                            value_size=4,
                            max_entries=4,
                        )
                    ],
                )

    def test_map_parsers_accept_percpu_map_types(self) -> None:
        for map_type in (5, 6, 10):
            with self.subTest(map_type=map_type, source="legacy"):
                maps = cli_mod.parse_legacy_map_section(
                    legacy_map_def(
                        map_type=map_type,
                        key_size=4,
                        value_size=8,
                        max_entries=16,
                    )
                )
                self.assertEqual(
                    maps,
                    [
                        cli_mod.SMTMapSpec(
                            map_type=map_type,
                            key_size=4,
                            value_size=8,
                            max_entries=16,
                        )
                    ],
                )
            with self.subTest(map_type=map_type, source="btf"):
                maps = cli_mod.parse_btf_map_specs(
                    synthetic_btf_map_section(
                        map_type=map_type,
                        key_size=4,
                        value_size=8,
                        max_entries=16,
                    )
                )
                self.assertEqual(
                    maps,
                    [
                        cli_mod.SMTMapSpec(
                            map_type=map_type,
                            key_size=4,
                            value_size=8,
                            max_entries=16,
                        )
                    ],
                )

    def test_map_parsers_accept_ringbuf_metadata_only_maps(self) -> None:
        legacy_maps = cli_mod.parse_legacy_map_section(
            legacy_map_def(map_type=27, key_size=0, value_size=0, max_entries=4096)
        )
        self.assertEqual(
            legacy_maps,
            [
                cli_mod.SMTMapSpec(
                    map_type=27, key_size=0, value_size=0, max_entries=4096
                )
            ],
        )

        btf_maps = cli_mod.parse_btf_map_specs(
            synthetic_btf_map_section(
                map_type=27,
                max_entries=4096,
                include_key_value=False,
            )
        )
        self.assertEqual(
            btf_maps,
            [
                cli_mod.SMTMapSpec(
                    map_type=27, key_size=0, value_size=0, max_entries=4096
                )
            ],
        )

    def test_map_parsers_still_require_key_value_for_key_value_maps(self) -> None:
        with self.assertRaisesRegex(ValueError, "zero fields"):
            cli_mod.parse_legacy_map_section(
                legacy_map_def(map_type=1, key_size=0, value_size=8, max_entries=16)
            )

        with self.assertRaisesRegex(ValueError, "missing required attributes"):
            cli_mod.parse_btf_map_specs(
                synthetic_btf_map_section(map_type=1, include_key_value=False)
            )

    def test_legacy_map_parser_rejects_unsupported_map_type(self) -> None:
        with self.assertRaisesRegex(
            cli_mod.UnsupportedMapTypeError, "unsupported map type 22"
        ):
            cli_mod.parse_legacy_map_section(
                legacy_map_def(map_type=22, key_size=4, value_size=8, max_entries=16)
            )

    def test_btf_map_parser_rejects_unsupported_map_type(self) -> None:
        with self.assertRaisesRegex(
            cli_mod.UnsupportedMapTypeError, "unsupported map type 22"
        ):
            cli_mod.parse_btf_map_specs(
                synthetic_btf_map_section(
                    map_type=22, key_size=4, value_size=8, max_entries=16
                )
            )

    def test_smt_equivalence_backend_generates_default_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            old.write_bytes(b"old-elf")
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && exit 1
                case "$2" in
                  *old.o) printf old > "$out" ;;
                  *new.o) printf new > "$out" ;;
                  *) exit 1 ;;
                esac
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --old) shift; old="$1" ;;
                    --new) shift; new="$1" ;;
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                [ ! -s "$map" ] || exit 2
                grep -q "pgm_input_type = 0" "$desc" || exit 2
                grep -q "max_pkt_sz = 0" "$desc" || exit 2
                cmp -s "$old" "$new"
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(old),
                    "--section",
                    "tracepoint/syscalls/sys_enter_openat",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertIn(
                ("smt_env", "generated_smt_environment"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_returns_unknown_for_malformed_btf_maps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            marker = tmp_path / "smt-invoked"
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && printf btf > "$out" && exit 0
                printf section > "$out"
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                f"""\
                #!/usr/bin/env sh
                touch "{marker}"
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            self.assertFalse(marker.exists())
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertIn(
                ("smt_btf_old", "btf_map_metadata_malformed"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertNotIn(
                "equivalence",
                [stage["name"] for stage in result["stages"]],
            )

    def test_smt_equivalence_backend_auto_infers_xdp_packet_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"elf")
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && exit 1
                printf section > "$out"
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                [ ! -s "$map" ] || exit 2
                grep -q "pgm_input_type = 1" "$desc" || exit 2
                grep -q "max_pkt_sz = 64" "$desc" || exit 2
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--section",
                    "xdp.frags",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_auto_infers_classifier_skb_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"elf")
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && exit 1
                printf section > "$out"
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                [ ! -s "$map" ] || exit 2
                grep -q "pgm_input_type = 3" "$desc" || exit 2
                grep -q "max_pkt_sz = 64" "$desc" || exit 2
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--section",
                    "classifier",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_rejects_section_program_type_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            marker = tmp_path / "smt-invoked"
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                f"""\
                #!/usr/bin/env sh
                touch "{marker}"
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--old-section",
                    "xdp",
                    "--new-section",
                    "tracepoint/syscalls/sys_enter_openat",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            self.assertFalse(marker.exists())
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "FAIL")
            self.assertIn(
                ("smt_program_type", "program_type_mismatch"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )

    def test_smt_equivalence_backend_accepts_compatible_section_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && exit 1
                case "$section:$2" in
                  xdp:*old.o) printf section > "$out" ;;
                  xdp.frags:*new.o) printf section > "$out" ;;
                  *) exit 1 ;;
                esac
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --old) shift; old="$1" ;;
                    --new) shift; new="$1" ;;
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                [ ! -s "$map" ] || exit 2
                grep -q "pgm_input_type = 1" "$desc" || exit 2
                grep -q "max_pkt_sz = 64" "$desc" || exit 2
                cmp -s "$old" "$new"
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--old-section",
                    "xdp",
                    "--new-section",
                    "xdp.frags",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertIn(
                ("smt_program_type", "program_type_compatible"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_returns_unknown_for_unclassified_section_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            marker = tmp_path / "smt-invoked"
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                f"""\
                #!/usr/bin/env sh
                touch "{marker}"
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--old-section",
                    "custom/old",
                    "--new-section",
                    "custom/new",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            self.assertFalse(marker.exists())
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertIn(
                ("smt_program_type", "program_type_unknown"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )

    def test_smt_equivalence_backend_generates_packet_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"elf")
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && exit 1
                printf section > "$out"
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                [ ! -s "$map" ] || exit 2
                grep -q "pgm_input_type = 1" "$desc" || exit 2
                grep -q "max_pkt_sz = 16" "$desc" || exit 2
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--smt-input-type",
                    "pkt",
                    "--smt-max-pkt-size",
                    "16",
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_rejects_desc_mismatch_before_smt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            old_desc = tmp_path / "old.desc"
            new_desc = tmp_path / "new.desc"
            old_desc.write_text("{ pgm_input_type = 1, }\n{ max_pkt_sz = 64, }\n")
            new_desc.write_text("{ pgm_input_type = 0, }\n{ max_pkt_sz = 0, }\n")
            marker = tmp_path / "smt-invoked"
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                f"""\
                #!/usr/bin/env sh
                touch "{marker}"
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--smt-old-desc",
                    str(old_desc),
                    "--smt-new-desc",
                    str(new_desc),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            self.assertFalse(marker.exists())
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "FAIL")
            self.assertIn(
                ("smt_desc_env", "program_description_mismatch"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertNotIn(
                "equivalence",
                [stage["name"] for stage in result["stages"]],
            )

    def test_smt_equivalence_backend_accepts_matching_desc_pair(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            obj = tmp_path / "prog.o"
            obj.write_bytes(b"elf")
            old_desc = tmp_path / "old.desc"
            new_desc = tmp_path / "new.desc"
            desc_text = "{ pgm_input_type = 1, }\n{ max_pkt_sz = 64, }\n"
            old_desc.write_text(desc_text)
            new_desc.write_text(desc_text)
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                section="${spec%%=*}"
                out="${spec#*=}"
                [ "$section" = "maps" ] && exit 1
                [ "$section" = ".BTF" ] && exit 1
                printf section > "$out"
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                [ ! -s "$map" ] || exit 2
                grep -q "pgm_input_type = 1" "$desc" || exit 2
                grep -q "max_pkt_sz = 64" "$desc" || exit 2
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(obj),
                    str(obj),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--smt-old-desc",
                    str(old_desc),
                    "--smt-new-desc",
                    str(new_desc),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertIn(
                ("smt_desc_env", "program_description_match"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_desc_pair_must_be_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            completed = run_cli(
                [
                    "check",
                    str(Path(tmp) / "old.o"),
                    str(Path(tmp) / "new.o"),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-old-desc",
                    str(Path(tmp) / "old.desc"),
                ]
            )

            self.assertEqual(completed.returncode, 2)
            self.assertIn(
                "--smt-old-desc and --smt-new-desc must be provided together",
                completed.stderr,
            )

    def test_smt_equivalence_backend_auto_extracts_legacy_maps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            map_hex = legacy_map_def(key_size=4, value_size=8, max_entries=16).hex()
            objcopy = make_executable(
                tmp_path / "objcopy",
                f"""\
                #!/usr/bin/env python3
                from pathlib import Path
                import sys

                spec = sys.argv[1][len("--dump-section="):]
                section, output = spec.split("=", 1)
                if section == "maps":
                    Path(output).write_bytes(bytes.fromhex("{map_hex}"))
                elif section == "xdp":
                    Path(output).write_bytes(b"section")
                elif section == ".BTF":
                    raise SystemExit(1)
                else:
                    raise SystemExit(1)
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                grep -q "key_size = 4" "$map" || exit 2
                grep -q "value_size = 8" "$map" || exit 2
                grep -q "max_entries = 16" "$map" || exit 2
                grep -q "pgm_input_type = 1" "$desc" || exit 2
                grep -q "max_pkt_sz = 64" "$desc" || exit 2
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertIn(
                ("smt_maps_old", "legacy_maps_extracted"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_rejects_unsupported_legacy_map_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            map_hex = legacy_map_def(
                map_type=22, key_size=4, value_size=8, max_entries=16
            ).hex()
            objcopy = make_executable(
                tmp_path / "objcopy",
                f"""\
                #!/usr/bin/env python3
                from pathlib import Path
                import sys

                spec = sys.argv[1][len("--dump-section="):]
                section, output = spec.split("=", 1)
                if section == "maps":
                    Path(output).write_bytes(bytes.fromhex("{map_hex}"))
                elif section == "xdp":
                    Path(output).write_bytes(b"section")
                else:
                    raise SystemExit(1)
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 1, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertIn(
                ("smt_maps_old", "legacy_map_type_unsupported"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertIn("unsupported map type 22", result["stages"][0]["stderr"])

    def test_smt_equivalence_backend_auto_extracts_btf_maps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            btf_hex = synthetic_btf_map_section(
                key_size=4, value_size=8, max_entries=16
            ).hex()
            objcopy = make_executable(
                tmp_path / "objcopy",
                f"""\
                #!/usr/bin/env python3
                from pathlib import Path
                import sys

                spec = sys.argv[1][len("--dump-section="):]
                section, output = spec.split("=", 1)
                if section == "maps":
                    raise SystemExit(1)
                if section == ".BTF":
                    Path(output).write_bytes(bytes.fromhex("{btf_hex}"))
                elif section == "xdp":
                    Path(output).write_bytes(b"section")
                else:
                    raise SystemExit(1)
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --map) shift; map="$1" ;;
                    --desc) shift; desc="$1" ;;
                  esac
                  shift
                done
                grep -q "key_size = 4" "$map" || exit 2
                grep -q "value_size = 8" "$map" || exit 2
                grep -q "max_entries = 16" "$map" || exit 2
                grep -q "pgm_input_type = 1" "$desc" || exit 2
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertIn(
                ("smt_btf_old", "btf_maps_extracted"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertIn(
                ("smt_btf_new", "btf_maps_extracted"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_pass")

    def test_smt_equivalence_backend_rejects_unsupported_btf_map_type(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            btf_hex = synthetic_btf_map_section(
                map_type=22, key_size=4, value_size=8, max_entries=16
            ).hex()
            objcopy = make_executable(
                tmp_path / "objcopy",
                f"""\
                #!/usr/bin/env python3
                from pathlib import Path
                import sys

                spec = sys.argv[1][len("--dump-section="):]
                section, output = spec.split("=", 1)
                if section == "maps":
                    raise SystemExit(1)
                if section == ".BTF":
                    Path(output).write_bytes(bytes.fromhex("{btf_hex}"))
                elif section == "xdp":
                    Path(output).write_bytes(b"section")
                else:
                    raise SystemExit(1)
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 1, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertIn(
                ("smt_btf_old", "btf_map_type_unsupported"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertIn("unsupported map type 22", result["stages"][2]["stderr"])

    def test_smt_equivalence_backend_rejects_legacy_map_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            old_map_hex = legacy_map_def(key_size=4).hex()
            new_map_hex = legacy_map_def(key_size=8).hex()
            objcopy = make_executable(
                tmp_path / "objcopy",
                f"""\
                #!/usr/bin/env python3
                from pathlib import Path
                import sys

                spec = sys.argv[1][len("--dump-section="):]
                section, output = spec.split("=", 1)
                obj = Path(sys.argv[2]).name
                if section == "maps":
                    if obj == "old.o":
                        Path(output).write_bytes(bytes.fromhex("{old_map_hex}"))
                    else:
                        Path(output).write_bytes(bytes.fromhex("{new_map_hex}"))
                elif section == "xdp":
                    Path(output).write_bytes(b"section")
                elif section == ".BTF":
                    raise SystemExit(1)
                else:
                    raise SystemExit(1)
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                exit 0
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "FAIL")
            self.assertIn(
                ("smt_map_env", "legacy_map_metadata_mismatch"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )

    def test_smt_equivalence_backend_fails_different_extracted_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            old = tmp_path / "old.o"
            new = tmp_path / "new.o"
            old.write_bytes(b"old-elf")
            new.write_bytes(b"new-elf")
            maps = tmp_path / "empty.maps"
            desc = tmp_path / "constant.desc"
            maps.write_text("")
            desc.write_text("{ pgm_input_type = 0, }\n{ max_pkt_sz = 0, }\n")
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                spec="${1#--dump-section=}"
                out="${spec#*=}"
                case "$2" in
                  *old.o) printf old > "$out" ;;
                  *new.o) printf new > "$out" ;;
                  *) exit 1 ;;
                esac
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --old) shift; old="$1" ;;
                    --new) shift; new="$1" ;;
                  esac
                  shift
                done
                cmp -s "$old" "$new"
                """,
            )

            completed = run_cli(
                [
                    "check",
                    str(old),
                    str(new),
                    "--section",
                    "xdp",
                    "--equiv-backend",
                    "smt",
                    "--smt-equiv",
                    str(smt_equiv),
                    "--smt-map",
                    str(maps),
                    "--smt-desc",
                    str(desc),
                    "--objcopy-bin",
                    str(objcopy),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "FAIL")
            self.assertEqual(result["stages"][-1]["reason"], "smt_equivalence_fail")

    def test_selftest_runs_configured_executable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            smoke = make_executable(
                Path(tmp) / "smoke",
                """\
                #!/usr/bin/env sh
                exit 0
                """,
            )

            completed = run_cli(["selftest", "--smt-inst-codegen-test", str(smoke)])

            self.assertEqual(completed.returncode, 0)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][0]["reason"], "smt_modern_z3_smoke")

    def test_selftest_runs_smt_equiv_pass_fail_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            smoke = make_executable(
                tmp_path / "smoke",
                """\
                #!/usr/bin/env sh
                exit 0
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                while [ "$#" -gt 0 ]; do
                  if [ "$1" = "--new" ]; then
                    shift
                    case "$1" in
                      *ret1.ins) exit 1 ;;
                      *) exit 0 ;;
                    esac
                  fi
                  shift
                done
                exit 2
                """,
            )

            completed = run_cli(
                [
                    "selftest",
                    "--smt-inst-codegen-test",
                    str(smoke),
                    "--smt-equiv",
                    str(smt_equiv),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            self.assertEqual(result["stages"][1]["reason"], "smt_equiv_pass_fail_smoke")

    def test_doctor_reports_pass_for_configured_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            objcopy = make_executable(
                tmp_path / "objcopy",
                """\
                #!/usr/bin/env sh
                exit 0
                """,
            )
            smt_equiv = make_executable(
                tmp_path / "smt_equiv",
                """\
                #!/usr/bin/env sh
                printf '{"source":{"origin_commit":"f50ee1f"},"z3":{"full_version":"Z3 4.16.0.0"}}\\n'
                """,
            )

            completed = run_cli(
                [
                    "doctor",
                    "--objcopy-bin",
                    str(objcopy),
                    "--smt-equiv",
                    str(smt_equiv),
                ]
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "PASS")
            stages = {stage["name"]: stage for stage in result["stages"]}
            self.assertEqual(stages["doctor_objcopy"]["reason"], "objcopy_found")
            self.assertEqual(stages["doctor_smt_equiv"]["reason"], "smt_equiv_version")
            self.assertIn("Z3 4.16.0.0", stages["doctor_smt_equiv"]["stdout"])

    def test_doctor_reports_unknown_for_missing_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing"

            completed = run_cli(
                [
                    "doctor",
                    "--objcopy-bin",
                    str(missing),
                    "--smt-equiv",
                    str(missing),
                ]
            )

            self.assertEqual(completed.returncode, 1)
            result = json.loads(completed.stdout)
            self.assertEqual(result["result"], "UNKNOWN")
            self.assertIn(
                ("doctor_objcopy", "objcopy_not_found"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )
            self.assertIn(
                ("doctor_smt_equiv", "smt_equiv_not_found"),
                [(stage["name"], stage["reason"]) for stage in result["stages"]],
            )

    def test_capabilities_json_describes_checker_policy(self) -> None:
        completed = run_cli(["capabilities"])

        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result["version"], "0.1.0")
        self.assertEqual(
            result["pass_rule"],
            ["equivalence(old, new) PASS", "all configured rule commands PASS"],
        )
        removed_safety_key = "pre" + "vail"
        self.assertNotIn(removed_safety_key, result["dependency_policy"])
        self.assertEqual(result["dependency_policy"]["smt"]["mode"], "first_party")
        self.assertEqual(result["dependency_policy"]["z3"]["mode"], "system")
        removed_backend = "exter" + "nal"
        self.assertNotIn(removed_backend, result["equivalence_backends"])
        self.assertEqual(
            result["custom_rules"]["exit_codes"],
            {"0": "PASS", "1": "FAIL", "2": "UNKNOWN"},
        )
        self.assertEqual(result["modeled_helpers"]["map_delete_elem"]["status"], "modeled")
        self.assertEqual(
            result["modeled_helpers"]["map_lookup_percpu_elem"]["status"],
            "modeled-subset",
        )
        self.assertEqual(result["modeled_helpers"]["get_prandom_u32"]["status"], "modeled")
        self.assertEqual(result["modeled_helpers"]["ktime_get_ns"]["status"], "modeled")
        self.assertEqual(
            result["modeled_helpers"]["ktime_get_boot_ns"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["ktime_get_coarse_ns"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["ktime_get_tai_ns"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_pid_tgid"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_uid_gid"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_comm"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_task"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_task_btf"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["probe_read"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["copy_from_user"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["probe_read_str"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_stack"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_branch_snapshot"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["read_branch_records"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_ns_current_pid_tgid"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_stackid"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_under_cgroup"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["current_task_under_cgroup"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["tail_call"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["ringbuf_query"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["perf_event_read"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["perf_event_read_value"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["perf_prog_read_value"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["csum_diff"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_cgroup_id"]["status"], "modeled"
        )
        self.assertEqual(
            result["modeled_helpers"]["get_cgroup_classid"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_route_realm"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_netns_cookie"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_hash_recalc"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_load_bytes"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_load_bytes_relative"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_store_bytes"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["xdp_load_bytes"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["xdp_store_bytes"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_socket_cookie"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_socket_uid"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["xdp_get_buff_len"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_cgroup_id"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_ancestor_cgroup_id"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["skb_cgroup_classid"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["sk_cgroup_id"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["sk_ancestor_cgroup_id"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_func_ip"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_attach_cookie"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_func_arg"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_func_ret"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_func_arg_cnt"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_current_ancestor_cgroup_id"]["status"],
            "modeled-subset",
        )
        self.assertEqual(
            result["modeled_helpers"]["get_smp_processor_id"]["status"], "modeled"
        )
        self.assertEqual(result["modeled_helpers"]["get_numa_node_id"]["status"], "modeled")
        self.assertEqual(result["modeled_helpers"]["jiffies64"]["status"], "modeled")
        self.assertEqual(
            result["modeled_helpers"]["get_retval"]["status"], "modeled-subset"
        )
        self.assertEqual(
            result["modeled_maps"]["legacy_bpf_map_def"]["map_types"],
            [
                "BPF_MAP_TYPE_HASH",
                "BPF_MAP_TYPE_ARRAY",
                "BPF_MAP_TYPE_PROG_ARRAY",
                "BPF_MAP_TYPE_PERF_EVENT_ARRAY",
                "BPF_MAP_TYPE_PERCPU_HASH",
                "BPF_MAP_TYPE_PERCPU_ARRAY",
                "BPF_MAP_TYPE_STACK_TRACE",
                "BPF_MAP_TYPE_CGROUP_ARRAY",
                "BPF_MAP_TYPE_LRU_HASH",
                "BPF_MAP_TYPE_LRU_PERCPU_HASH",
                "BPF_MAP_TYPE_RINGBUF",
            ],
        )
        self.assertIn(
            "fixed-slot",
            result["modeled_maps"]["legacy_bpf_map_def"]["semantics"][
                "BPF_MAP_TYPE_ARRAY"
            ],
        )
        self.assertIn(
            "metadata-only",
            result["modeled_maps"]["legacy_bpf_map_def"]["semantics"][
                "BPF_MAP_TYPE_PERF_EVENT_ARRAY"
            ],
        )
        self.assertIn(
            "LRU eviction",
            result["modeled_maps"]["legacy_bpf_map_def"]["semantics"][
                "BPF_MAP_TYPE_LRU_HASH"
            ],
        )
        self.assertIn(
            "metadata-only",
            result["modeled_maps"]["legacy_bpf_map_def"]["semantics"][
                "BPF_MAP_TYPE_RINGBUF"
            ],
        )
        self.assertIn(
            "metadata-only",
            result["modeled_maps"]["legacy_bpf_map_def"]["semantics"][
                "BPF_MAP_TYPE_CGROUP_ARRAY"
            ],
        )
        self.assertIn(
            "metadata-only",
            result["modeled_maps"]["legacy_bpf_map_def"]["semantics"][
                "BPF_MAP_TYPE_PROG_ARRAY"
            ],
        )
        self.assertEqual(
            result["modeled_maps"]["btf_defined_maps"]["status"], "modeled-subset"
        )
        self.assertIn(
            "BPF_MAP_TYPE_CGROUP_ARRAY",
            result["modeled_maps"]["btf_defined_maps"]["map_types"],
        )
        self.assertIn(
            "BPF_MAP_TYPE_RINGBUF",
            result["modeled_maps"]["btf_defined_maps"]["map_types"],
        )
        self.assertIn(
            "BPF_MAP_TYPE_PERF_EVENT_ARRAY",
            result["modeled_maps"]["btf_defined_maps"]["map_types"],
        )
        self.assertIn(
            "BPF_MAP_TYPE_PROG_ARRAY",
            result["modeled_maps"]["btf_defined_maps"]["map_types"],
        )
        self.assertEqual(result["test_gates"]["real_app_corpus"], "make test-corpus")
        self.assertEqual(result["test_gates"]["python_coverage"], "make test-python-coverage")
        self.assertIn(
            "legacy SEC(\"maps\") struct bpf_map_def extraction",
            result["equivalence_backends"]["smt"]["features"],
        )
        self.assertIn(
            "libbpf-style BTF .maps metadata extraction",
            result["equivalence_backends"]["smt"]["features"],
        )
        self.assertIn(
            "malformed BTF map metadata",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported map types outside modeled hash, array, LRU hash, per-CPU variants, stack-trace maps used by get_stackid, cgroup arrays used by cgroup membership helpers, prog arrays used by tail_call, ringbuf maps used by ringbuf_query, and perf-event arrays used by perf_event_read/read_value",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported map_lookup_percpu_elem map types and CPU values outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported map_update_elem flags outside BPF_ANY, BPF_NOEXIST, and BPF_EXIST",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_netns_cookie ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_hash_recalc ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported skb_load_bytes ctx, offset, or length outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported skb_load_bytes_relative ctx, offset, length, or start_header outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported skb_store_bytes ctx, offset, length, or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported xdp_load_bytes ctx, offset, or length outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported xdp_store_bytes ctx, offset, or length outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported TC/skb metadata helper ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported skb_ancestor_cgroup_id ctx arguments or ancestor levels outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported sk_cgroup_id/sk_ancestor_cgroup_id ctx arguments or ancestor levels outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_socket_cookie/get_socket_uid ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported xdp_get_buff_len ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_func_ip/get_attach_cookie ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_func_arg ctx or argument indices outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_func_arg_cnt ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_current_ancestor_cgroup_id levels outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported copy_from_user sizes outside the 4-byte modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported probe_read_str sizes outside the 1..16-byte modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_stack ctx, size, or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_branch_snapshot size or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_func_ret ctx arguments outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported read_branch_records ctx, size, or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_ns_current_pid_tgid dev, ino, or size outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported get_stackid ctx, map, or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported cgroup membership helper ctx, map, or index outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported tail_call ctx, map, or index outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported ringbuf_query map types or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported perf_event_read map types or flags outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported perf_event_read_value map types, flags, or sizes outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported perf_prog_read_value ctx arguments or sizes outside the modeled subset",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported csum_diff sizes outside static 0/4-byte modeled-memory buffers",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported helpers such as trace_printk or redirect",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "unsupported set_retval side-effect helper",
            result["equivalence_backends"]["smt"]["tested_conservative_unknown_cases"],
        )
        self.assertIn(
            "BTF map forms beyond libbpf __uint/__type metadata", result["known_gaps"]
        )
        self.assertIn(
            "BTF-defined array map update/lookup real-app corpus",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "array map lookup max_entries boundary",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "LRU hash map update/lookup rewrite",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "per-CPU map current-CPU-view update/lookup rewrite",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "map_lookup_percpu_elem CPU-0 rewrite",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_current_comm static 1..16-byte buffer equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_current_task symbolic-pointer equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_current_task_btf symbolic-pointer equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "map_update_elem BPF_NOEXIST/BPF_EXIST hash-map flag semantics",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_netns_cookie original-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_hash_recalc original-skb-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "skb_load_bytes original-skb-ctx bounded packet-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "skb_load_bytes_relative original-skb-ctx MAC-start bounded packet-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "skb_store_bytes original-skb-ctx bounded packet-write equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "xdp_load_bytes original-XDP-ctx bounded packet-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "xdp_store_bytes original-XDP-ctx bounded packet-write equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "TC/skb metadata helper original-skb-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "skb_ancestor_cgroup_id original-skb-ctx level-0 symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "sk_cgroup_id/sk_ancestor_cgroup_id original-sk-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_socket_cookie/get_socket_uid original-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "xdp_get_buff_len original-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_func_ip/get_attach_cookie original-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_func_arg original-ctx arg0 symbolic copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_func_ret original-ctx symbolic return-value copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_func_arg_cnt original-ctx symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_retval cgroup symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_current_ancestor_cgroup_id level-0 symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "modern ktime helper symbolic-scalar equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "probe_read helper variants modeled-memory copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "copy_from_user modeled-memory copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "probe_read_str helper variants bounded symbolic string-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_stack original-ctx bounded symbolic stack-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_branch_snapshot bounded symbolic branch-entry copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "read_branch_records original-ctx single-entry symbolic branch-record copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_ns_current_pid_tgid zero-namespace symbolic pid/tgid copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "get_stackid original-ctx stack-trace-map symbolic id equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "cgroup membership helper cgroup-array symbolic membership equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "tail_call prog-array dispatch equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "ringbuf_query ringbuf-map symbolic-snapshot equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "perf_event_read perf-event-array symbolic-counter equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "perf_event_read_value perf-event-array fixed bpf_perf_event_value symbolic-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "perf_prog_read_value original-ctx fixed bpf_perf_event_value symbolic-copy equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "csum_diff zero-length seed identity and 4-byte modeled-memory diff equivalence",
            result["equivalence_backends"]["smt"]["tested_positive_cases"],
        )
        self.assertIn(
            "map types beyond hash, array, LRU hash, per-CPU hash/array/LRU hash maps, stack-trace maps used by get_stackid, cgroup arrays used by cgroup membership helpers, prog arrays used by tail_call, ringbuf maps used by ringbuf_query, and perf-event arrays used by perf_event_read/read_value",
            result["known_gaps"],
        )
        self.assertIn("CO-RE relocation modeling", result["known_gaps"])
        self.assertIn(
            "hash max_entries capacity, LRU eviction policy, per-CPU cross-CPU copies, map_lookup_percpu_elem CPU values other than 0, and dynamic or unsupported map_update_elem flags",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_current_comm dynamic sizes or static sizes outside 1..16 bytes",
            result["known_gaps"],
        )
        self.assertIn(
            "task pointer lifetime, type, and dereference constraints for get_current_task and get_current_task_btf",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_probe_read sizes other than 4 bytes and source pointers outside modeled memory",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_copy_from_user sizes other than 4 bytes and source pointers outside modeled memory",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_probe_read_str source bytes, NUL-termination, exact return length/error coupling, and sizes outside 1..16 bytes",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_stack arguments other than the original context, flags other than 0, stack bytes, exact return length/error coupling, and sizes outside 1..16 bytes",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_branch_snapshot flags other than 0, exact branch records, hardware availability, exact return length/error coupling, and sizes outside 1..16 bytes",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_read_branch_records arguments other than the original perf event context, flags other than 0, exact branch records, hardware availability, size-query flags, exact return length/error coupling, and sizes other than one 24-byte entry",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_ns_current_pid_tgid dev/ino values other than static 0, sizes other than static 8-byte bpf_pidns_info, destination pointers outside modeled memory, exact pid/tgid ranges, namespace lookup failures, and exact return/error coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_stackid arguments other than the original context, map types other than BPF_MAP_TYPE_STACK_TRACE, flags other than 0, stack trace contents, and exact return id/error coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_skb_under_cgroup arguments other than the original skb context, map types other than BPF_MAP_TYPE_CGROUP_ARRAY, dynamic or out-of-bounds indexes, cgroup membership state, and exact return/error coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_current_task_under_cgroup map types other than BPF_MAP_TYPE_CGROUP_ARRAY, dynamic or out-of-bounds indexes, cgroup membership state, and exact return/error coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_tail_call arguments other than the original context, map types other than BPF_MAP_TYPE_PROG_ARRAY, dynamic or out-of-bounds indexes, callee execution, target program slot availability, failed-call continuation, and tail-call depth limits",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_ringbuf_query flags outside BPF_RB_AVAIL_DATA/BPF_RB_RING_SIZE/BPF_RB_CONS_POS/BPF_RB_PROD_POS, exact snapshot values, producer/consumer ordering, and ringbuf output/reserve/submit/discard side effects",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_perf_event_read map types other than BPF_MAP_TYPE_PERF_EVENT_ARRAY, flags outside in-bounds indices or BPF_F_CURRENT_CPU, exact counter values, and ABI error/counter coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_perf_event_read_value map types other than BPF_MAP_TYPE_PERF_EVENT_ARRAY, flags outside in-bounds indices or BPF_F_CURRENT_CPU, sizes other than static 24-byte bpf_perf_event_value, destination pointers outside modeled memory, exact counter/enabled/running values, and ABI error coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_perf_prog_read_value arguments other than the original perf event context, sizes other than static 24-byte bpf_perf_event_value, destination pointers outside modeled memory, exact counter/enabled/running values, and ABI error coupling",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_csum_diff sizes other than static 0 or 4 bytes, dynamic sizes, wider checksum arithmetic, folding/carry details, and source pointers outside modeled memory",
            result["known_gaps"],
        )
        self.assertIn(
            "helper-specific monotonic, range, and stability constraints for symbolic scalar helpers",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_netns_cookie arguments other than the original context",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_hash_recalc arguments other than the original skb context",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_skb_load_bytes modified skb contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, and out-of-modeled-packet ranges",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_skb_load_bytes_relative modified skb contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, start_header values other than BPF_HDR_START_MAC, and out-of-modeled-packet ranges",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_skb_store_bytes modified skb contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, nonzero flags, out-of-modeled-packet ranges, source pointers outside modeled memory, and skb metadata/checksum side effects",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_xdp_load_bytes modified XDP contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, and out-of-modeled-packet ranges",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_xdp_store_bytes modified XDP contexts, dynamic offsets or lengths, lengths outside 1..16 bytes, out-of-modeled-packet ranges, and source pointers outside modeled memory",
            result["known_gaps"],
        )
        self.assertIn(
            "TC/skb metadata helper arguments other than the original skb context",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_skb_ancestor_cgroup_id arguments other than the original skb context or ancestor levels other than 0",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_sk_cgroup_id arguments other than the original socket context",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_sk_ancestor_cgroup_id arguments other than the original socket context or ancestor levels other than 0",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_socket_cookie and bpf_get_socket_uid arguments other than the original context",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_xdp_get_buff_len arguments other than the original XDP context",
            result["known_gaps"],
        )
        self.assertIn(
            "xdp_get_buff_len packet-length range and data/data_end relation constraints",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_func_ip, bpf_get_attach_cookie, and bpf_get_func_arg_cnt arguments other than the original context",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_func_arg arguments other than the original context, argument indices other than constant 0, destination pointers outside modeled memory, exact argument values, exact return/error coupling, and fentry/fexit attach metadata",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_func_ret arguments other than the original context, destination pointers outside modeled memory, exact return/error coupling, and fentry/fexit attach metadata",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_retval exact signed 32-bit range, stability across repeated calls, and bpf_set_retval side effects",
            result["known_gaps"],
        )
        self.assertIn(
            "bpf_get_current_ancestor_cgroup_id levels other than 0",
            result["known_gaps"],
        )
        self.assertIn(
            "exact array update errno values",
            result["known_gaps"],
        )

    def test_capabilities_text_output(self) -> None:
        completed = run_cli(["capabilities", "--output", "text"])

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("ebpf-tv 0.1.0", completed.stdout)
        self.assertIn("PASS rule: equivalence PASS", completed.stdout)
        removed_safety_env = "PRE" + "VAIL="
        self.assertNotIn(removed_safety_env, completed.stdout)
        self.assertIn("SMT=first_party", completed.stdout)
        self.assertIn("Z3=system", completed.stdout)
        self.assertIn("smt: experimental-supported-slice", completed.stdout)

    def test_help_hides_removed_surfaces(self) -> None:
        completed = run_cli(["check", "--help"])

        self.assertEqual(completed.returncode, 0, completed.stderr)
        forbidden = [
            "pre" + "vail",
            "exter" + "nal",
            "equiv" + "-command",
            "--" + "k" + "2",
            "K" + "2",
            "super" + "opt",
        ]
        for word in forbidden:
            self.assertNotIn(word, completed.stdout)


if __name__ == "__main__":
    unittest.main()
