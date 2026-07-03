#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

from ebpf_fixtures import (
    legacy_map_def,
    map_lookup_only,
    map_update_then_lookup,
    map_update_then_stack_read,
    packet_byte,
    return_constant,
    return_input_direct,
    return_input_via_stack,
    return_one_via_add,
)


def make_executable(path: Path, content: str) -> Path:
    path.write_text(textwrap.dedent(content), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def compile_bpf(clang: str, source: Path, output: Path, debug: bool = False) -> bool:
    completed = subprocess.run(
        [
            clang,
            "-target",
            "bpf",
            "-O2",
            "-g" if debug else "-g0",
            "-c",
            str(source),
            "-o",
            str(output),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        print("SKIP: clang cannot compile -target bpf on this host")
        print(completed.stderr)
        return False
    return True


def dump_required_section(objcopy: str, obj: Path, section: str, output: Path) -> None:
    completed = subprocess.run(
        [objcopy, f"--dump-section={section}={output}", str(obj)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert (
        completed.returncode == 0 and output.exists() and output.stat().st_size > 0
    ), (
        completed.stdout,
        completed.stderr,
    )


def update_section(objcopy: str, base: Path, section_data: Path, output: Path) -> None:
    completed = subprocess.run(
        [objcopy, f"--update-section=xdp={section_data}", str(base), str(output)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)


def add_section(objcopy: str, base: Path, name: str, section_data: Path, output: Path) -> None:
    completed = subprocess.run(
        [objcopy, f"--add-section={name}={section_data}", str(base), str(output)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, (completed.stdout, completed.stderr)


def run_check(
    repo_root: Path,
    old: Path,
    new: Path,
    smt_equiv: Path,
    extra_args: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "src")
    command = [
        sys.executable,
        "-m",
        "ebpf_tv",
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
        "llvm-objcopy",
        "--timeout",
        "120",
    ]
    if extra_args:
        command.extend(extra_args)
    return subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        raise SystemExit("usage: smt_cli_integration.py SMT_EQUIV REPO_ROOT")

    smt_equiv = Path(argv[1]).resolve()
    repo_root = Path(argv[2]).resolve()

    clang = shutil.which("clang")
    objcopy = shutil.which("llvm-objcopy")
    if clang is None or objcopy is None:
        print("SKIP: clang or llvm-objcopy is unavailable")
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        ret0_c = tmp_path / "ret0.c"
        ret1_c = tmp_path / "ret1.c"
        ret0_o = tmp_path / "ret0.o"
        ret0_btf_o = tmp_path / "ret0-btf.o"
        ret1_o = tmp_path / "ret1.o"
        ret0_btf_raw = tmp_path / "ret0.btf"
        ret1_raw = tmp_path / "ret1.ins"
        ret1_add_raw = tmp_path / "ret1-add.ins"
        direct_raw = tmp_path / "direct.ins"
        stack_raw = tmp_path / "stack.ins"
        map_update_lookup_raw = tmp_path / "map-update-lookup.ins"
        map_update_stack_raw = tmp_path / "map-update-stack.ins"
        map_lookup_raw = tmp_path / "map-lookup.ins"
        packet0_raw = tmp_path / "packet0.ins"
        packet1_raw = tmp_path / "packet1.ins"
        ret1_patched_o = tmp_path / "ret1-patched.o"
        ret1_add_patched_o = tmp_path / "ret1-add-patched.o"
        direct_patched_o = tmp_path / "direct-patched.o"
        stack_patched_o = tmp_path / "stack-patched.o"
        map_update_lookup_o = tmp_path / "map-update-lookup.o"
        map_update_stack_o = tmp_path / "map-update-stack.o"
        map_lookup_o = tmp_path / "map-lookup.o"
        packet0_o = tmp_path / "packet0.o"
        packet1_o = tmp_path / "packet1.o"
        legacy_map_section = tmp_path / "legacy-map-section.bin"
        map_update_lookup_auto_o = tmp_path / "map-update-lookup-auto.o"
        map_update_stack_auto_o = tmp_path / "map-update-stack-auto.o"
        empty_maps = tmp_path / "empty.maps"
        map_meta = tmp_path / "map.maps"
        constant_desc = tmp_path / "constant.desc"
        packet_desc = tmp_path / "packet.desc"
        template = """\
        #define SEC(NAME) __attribute__((section(NAME), used))
        SEC("xdp") int prog(void *ctx) { return VALUE; }
        char _license[] SEC("license") = "GPL";
        """
        ret0_c.write_text(template.replace("VALUE", "0"), encoding="utf-8")
        ret1_c.write_text(template.replace("VALUE", "1"), encoding="utf-8")

        if not compile_bpf(clang, ret0_c, ret0_o):
            return 0
        if not compile_bpf(clang, ret0_c, ret0_btf_o, debug=True):
            return 0
        if not compile_bpf(clang, ret1_c, ret1_o):
            return 0
        dump_required_section(objcopy, ret0_btf_o, ".BTF", ret0_btf_raw)

        ret1_raw.write_bytes(return_constant(1))
        ret1_add_raw.write_bytes(return_one_via_add())
        direct_raw.write_bytes(return_input_direct())
        stack_raw.write_bytes(return_input_via_stack())
        map_update_lookup_raw.write_bytes(map_update_then_lookup())
        map_update_stack_raw.write_bytes(map_update_then_stack_read())
        map_lookup_raw.write_bytes(map_lookup_only())
        packet0_raw.write_bytes(packet_byte(0))
        packet1_raw.write_bytes(packet_byte(1))
        legacy_map_section.write_bytes(legacy_map_def())
        empty_maps.write_text("")
        map_meta.write_text(
            "map0 { type = 1, key_size = 1, value_size = 1, "
            "max_entries = 32, fd = 0 }\n"
        )
        constant_desc.write_text("{ pgm_input_type = 0, }\n{ max_pkt_sz = 0, }\n")
        packet_desc.write_text("{ pgm_input_type = 1, }\n{ max_pkt_sz = 16, }\n")
        update_section(objcopy, ret1_o, ret1_raw, ret1_patched_o)
        update_section(objcopy, ret1_o, ret1_add_raw, ret1_add_patched_o)
        update_section(objcopy, ret1_o, direct_raw, direct_patched_o)
        update_section(objcopy, ret1_o, stack_raw, stack_patched_o)
        update_section(objcopy, ret1_o, map_update_lookup_raw, map_update_lookup_o)
        update_section(objcopy, ret1_o, map_update_stack_raw, map_update_stack_o)
        update_section(objcopy, ret1_o, map_lookup_raw, map_lookup_o)
        update_section(objcopy, ret1_o, packet0_raw, packet0_o)
        update_section(objcopy, ret1_o, packet1_raw, packet1_o)
        add_section(
            objcopy,
            map_update_lookup_o,
            "maps",
            legacy_map_section,
            map_update_lookup_auto_o,
        )
        add_section(
            objcopy,
            map_update_stack_o,
            "maps",
            legacy_map_section,
            map_update_stack_auto_o,
        )

        same = run_check(repo_root, ret0_o, ret0_o, smt_equiv)
        assert same.returncode == 0, (same.stdout, same.stderr)
        same_payload = json.loads(same.stdout)
        assert same_payload["result"] == "PASS", same_payload
        assert same_payload["stages"][-1]["reason"] == "smt_equivalence_pass", same_payload

        btf_no_maps = run_check(repo_root, ret0_btf_o, ret0_btf_o, smt_equiv)
        assert btf_no_maps.returncode == 0, (btf_no_maps.stdout, btf_no_maps.stderr)
        btf_no_maps_payload = json.loads(btf_no_maps.stdout)
        assert btf_no_maps_payload["result"] == "PASS", btf_no_maps_payload
        btf_no_maps_stages = [
            (stage["name"], stage["reason"]) for stage in btf_no_maps_payload["stages"]
        ]
        assert ("smt_btf_old", "btf_maps_not_found") in btf_no_maps_stages, (
            btf_no_maps_payload
        )
        assert ("smt_btf_new", "btf_maps_not_found") in btf_no_maps_stages, (
            btf_no_maps_payload
        )
        assert btf_no_maps_payload["stages"][-1]["reason"] == "smt_equivalence_pass", (
            btf_no_maps_payload
        )

        rewrite = run_check(
            repo_root,
            ret1_patched_o,
            ret1_add_patched_o,
            smt_equiv,
        )
        assert rewrite.returncode == 0, (rewrite.stdout, rewrite.stderr)
        rewrite_payload = json.loads(rewrite.stdout)
        assert rewrite_payload["result"] == "PASS", rewrite_payload
        assert rewrite_payload["stages"][-1]["reason"] == "smt_equivalence_pass", rewrite_payload
        assert rewrite_payload["stages"][-1]["exit_code"] == 0, rewrite_payload

        stack_rewrite = run_check(
            repo_root,
            direct_patched_o,
            stack_patched_o,
            smt_equiv,
        )
        assert stack_rewrite.returncode == 0, (
            stack_rewrite.stdout,
            stack_rewrite.stderr,
        )
        stack_payload = json.loads(stack_rewrite.stdout)
        assert stack_payload["result"] == "PASS", stack_payload
        assert stack_payload["stages"][-1]["reason"] == "smt_equivalence_pass", stack_payload
        assert stack_payload["stages"][-1]["exit_code"] == 0, stack_payload

        diff = run_check(repo_root, ret0_o, ret1_o, smt_equiv)
        assert diff.returncode == 1, (diff.stdout, diff.stderr)
        diff_payload = json.loads(diff.stdout)
        assert diff_payload["result"] == "FAIL", diff_payload
        assert diff_payload["stages"][-1]["reason"] == "smt_equivalence_fail", diff_payload

        map_env = [
            "--smt-map",
            str(map_meta),
            "--smt-desc",
            str(constant_desc),
        ]
        map_rewrite = run_check(
            repo_root,
            map_update_lookup_o,
            map_update_stack_o,
            smt_equiv,
            map_env,
        )
        assert map_rewrite.returncode == 0, (
            map_rewrite.stdout,
            map_rewrite.stderr,
        )
        map_payload = json.loads(map_rewrite.stdout)
        assert map_payload["result"] == "PASS", map_payload
        assert map_payload["stages"][-1]["reason"] == "smt_equivalence_pass", map_payload

        map_auto_rewrite = run_check(
            repo_root,
            map_update_lookup_auto_o,
            map_update_stack_auto_o,
            smt_equiv,
        )
        assert map_auto_rewrite.returncode == 0, (
            map_auto_rewrite.stdout,
            map_auto_rewrite.stderr,
        )
        map_auto_payload = json.loads(map_auto_rewrite.stdout)
        assert map_auto_payload["result"] == "PASS", map_auto_payload
        assert (
            "smt_maps_old",
            "legacy_maps_extracted",
        ) in [
            (stage["name"], stage["reason"]) for stage in map_auto_payload["stages"]
        ], map_auto_payload
        assert (
            map_auto_payload["stages"][-1]["reason"] == "smt_equivalence_pass"
        ), map_auto_payload

        map_diff = run_check(
            repo_root,
            map_update_lookup_o,
            map_lookup_o,
            smt_equiv,
            map_env,
        )
        assert map_diff.returncode == 1, (map_diff.stdout, map_diff.stderr)
        map_diff_payload = json.loads(map_diff.stdout)
        assert map_diff_payload["result"] == "FAIL", map_diff_payload
        assert (
            map_diff_payload["stages"][-1]["reason"] == "smt_equivalence_fail"
        ), map_diff_payload

        packet_env = [
            "--smt-map",
            str(empty_maps),
            "--smt-desc",
            str(packet_desc),
        ]
        packet_same = run_check(repo_root, packet0_o, packet0_o, smt_equiv, packet_env)
        assert packet_same.returncode == 0, (packet_same.stdout, packet_same.stderr)
        packet_same_payload = json.loads(packet_same.stdout)
        assert packet_same_payload["result"] == "PASS", packet_same_payload
        assert (
            packet_same_payload["stages"][-1]["reason"] == "smt_equivalence_pass"
        ), packet_same_payload

        packet_diff = run_check(repo_root, packet0_o, packet1_o, smt_equiv, packet_env)
        assert packet_diff.returncode == 1, (packet_diff.stdout, packet_diff.stderr)
        packet_diff_payload = json.loads(packet_diff.stdout)
        assert packet_diff_payload["result"] == "FAIL", packet_diff_payload
        assert (
            packet_diff_payload["stages"][-1]["reason"] == "smt_equivalence_fail"
        ), packet_diff_payload

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
