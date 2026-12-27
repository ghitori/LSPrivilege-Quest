#!/usr/bin/env python3
"""Unified root build, test, lint, and IDE compile-db orchestrator for LSPrivilege.

Uses Python 3 standard library only. Keeps Gradle confined inside app/ and places
all build outputs under build/.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
APP_DIR = ROOT / "app"
USERSPACE_DIR = ROOT / "userspace"
EXTRACT_DIR = ROOT / "tools" / "extract_rs"
BUILD_DIR = ROOT / "build"
JNILIBS_ARM64 = BUILD_DIR / "jniLibs" / "arm64-v8a"
BUILD_ASSETS = BUILD_DIR / "assets"
DEFAULT_API = 35
IS_WINDOWS = os.name == "nt"

# Multi-CRC ksud release source. One binary embeds every <crc>_kernelsu.ko;
# late-load selects the module by the CRC fingerprint mapped from the ROM build id.
KSUD_PROJECT_URL = "https://github.com/ghitori/ksud-quest3"
KSUD_TAG = "v3.3.2"
KSUD_MAP_URLS = (
    "https://raw.githubusercontent.com/ghitori/ksud-quest3/main/rom_crc_map.csv",
    "https://raw.github.com/ghitori/ksud-quest3/main/rom_crc_map.csv",
    "https://cdn.jsdelivr.net/gh/ghitori/ksud-quest3@main/rom_crc_map.csv",
)
KSUD_ASSET_DIR = BUILD_ASSETS / "ksud"
KSUD_KMI_MAP_NAME = "kmi_map.tsv"


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def run(
    cmd: list[str],
    *,
    cwd: Path = ROOT,
    env: dict[str, str] | None = None,
) -> None:
    printable = " ".join(cmd)
    print(f"+ [{cwd.relative_to(ROOT) if cwd != ROOT else '.'}] {printable}", flush=True)
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(cmd, cwd=str(cwd), env=merged_env)
    if proc.returncode != 0:
        sys.exit(proc.returncode)


def ksud_asset_url(name: str) -> str:
    return f"{KSUD_PROJECT_URL}/releases/download/{KSUD_TAG}/{name}"


def is_elf_bytes(data: bytes) -> bool:
    return len(data) > 4 and data[:4] == b"\x7fELF"


def is_valid_ksud(path: Path) -> bool:
    try:
        return is_elf_bytes(path.read_bytes())
    except OSError:
        return False


def csv_fields(data: bytes) -> list[str]:
    return csv.DictReader(io.StringIO(data.decode("utf-8"))).fieldnames or []


def is_valid_ksud_table(data: bytes) -> bool:
    try:
        fields = csv_fields(data)
    except (UnicodeDecodeError, csv.Error):
        return False
    return "crc" in fields and "kmi" in fields


def is_valid_kmi_map(data: bytes) -> bool:
    try:
        fields = csv_fields(data)
    except (UnicodeDecodeError, csv.Error):
        return False
    return "build_id" in fields and "crc_fingerprint" in fields


def fetch_cached(urls: str | tuple[str, ...], cache: Path, *, label: str, validate) -> bytes:
    if isinstance(urls, str):
        urls = (urls,)
    errors: list[str] = []
    for attempt in range(2):
        for url in urls:
            try:
                print(f"+ [ksud] downloading {label} {url}", flush=True)
                request = urllib.request.Request(url, headers={"User-Agent": "LSPrivilege-build"})
                with urllib.request.urlopen(request, timeout=120) as response:
                    data = response.read()
                if not validate(data):
                    raise ValueError(f"downloaded {label} is invalid")
                cache.parent.mkdir(parents=True, exist_ok=True)
                temp = cache.with_name(f".{cache.name}.tmp-{os.getpid()}")
                try:
                    temp.write_bytes(data)
                    temp.replace(cache)
                finally:
                    temp.unlink(missing_ok=True)
                return data
            except Exception as error:
                errors.append(f"{url}: {error}")
        if cache.is_file():
            cached = cache.read_bytes()
            if validate(cached):
                print(
                    f"warning: failed to download {label} ({errors[-1]}); using cached {cache}",
                    file=sys.stderr,
                    flush=True,
                )
                return cached
        if attempt == 0:
            time.sleep(1)
    fail(f"failed to download {label}: {'; '.join(errors)}")
    raise AssertionError("unreachable")


def parse_embedded_crcs(table_data: bytes) -> set[str]:
    rows = csv.DictReader(io.StringIO(table_data.decode("utf-8")))
    crcs: set[str] = set()
    for row in rows:
        for key in ("kmi", "crc"):
            value = (row.get(key) or "").strip()
            if value:
                crcs.add(value)
    if not crcs:
        raise ValueError("no embedded module CRCs in ksud_table.csv")
    return crcs


def build_kmi_map_text(map_data: bytes, embedded_crcs: set[str]) -> tuple[str, int]:
    rows = csv.DictReader(io.StringIO(map_data.decode("utf-8")))
    mappings: dict[str, str] = {}
    skipped = 0
    for row in rows:
        build_id = (row.get("build_id") or "").strip()
        kmi = (row.get("crc_fingerprint") or "").strip().lower()
        if not re.fullmatch(r"\d+", build_id) or not re.fullmatch(r"[0-9a-f]{16}", kmi):
            continue
        if kmi not in embedded_crcs:
            skipped += 1
            continue
        mappings[build_id] = kmi
    if not mappings:
        raise ValueError("no ROM build id maps to a module embedded in ksud")
    text = "".join(f"{build_id}\t{mappings[build_id]}\n" for build_id in sorted(mappings))
    return text, skipped


def download_ksud() -> None:
    cache_dir = BUILD_DIR / "downloads" / "ksud"
    ksud_cache = cache_dir / f"{KSUD_TAG}.ksud"
    table_cache = cache_dir / f"{KSUD_TAG}.ksud_table.csv"
    map_cache = cache_dir / "rom_crc_map.csv"

    previous_table = table_cache.read_bytes() if table_cache.is_file() else b""
    table_data = fetch_cached(
        ksud_asset_url("ksud_table.csv"),
        table_cache,
        label="ksud_table.csv",
        validate=is_valid_ksud_table,
    )
    if table_data != previous_table or not is_valid_ksud(ksud_cache):
        fetch_cached(ksud_asset_url("ksud"), ksud_cache, label="ksud", validate=is_elf_bytes)
    map_data = fetch_cached(
        KSUD_MAP_URLS,
        map_cache,
        label="rom_crc_map.csv",
        validate=is_valid_kmi_map,
    )
    try:
        embedded_crcs = parse_embedded_crcs(table_data)
        map_text, skipped = build_kmi_map_text(map_data, embedded_crcs)
    except (UnicodeDecodeError, csv.Error, ValueError) as error:
        fail(f"invalid ksud mapping metadata: {error}")
        raise AssertionError("unreachable")

    if BUILD_ASSETS.exists():
        shutil.rmtree(BUILD_ASSETS)
    ksud_target = KSUD_ASSET_DIR / "ksud"
    map_target = KSUD_ASSET_DIR / KSUD_KMI_MAP_NAME
    ksud_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ksud_cache, ksud_target)
    map_target.write_text(map_text, encoding="utf-8")
    print(
        f"+ [ksud] staged {KSUD_TAG} ksud ({len(embedded_crcs)} embedded modules, "
        f"{len(map_text.splitlines())} build-id KMI mappings) into build/assets",
        flush=True,
    )
    if skipped:
        print(
            f"warning: skipped {skipped} ROM mapping row(s) whose module is absent from {KSUD_TAG}",
            file=sys.stderr,
            flush=True,
        )


def read_local_properties() -> dict[str, str]:
    props: dict[str, str] = {}
    # Prefer app/local.properties; fall back to root local.properties.
    for path in (ROOT / "local.properties", APP_DIR / "local.properties"):
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            val = val.strip().replace(r"\:", ":").replace(r"\\", "\\")
            if val:
                props[key.strip()] = val
    return props


def host_prebuilt_tag() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows-x86_64"
    if sys_name == "darwin":
        return "darwin-x86_64"
    return "linux-x86_64"


def resolve_ondk(props: dict[str, str]) -> Path | None:
    raw = os.environ.get("ONDK_HOME") or props.get("ondk.dir")
    return Path(raw) if raw else None


def resolve_ndk(props: dict[str, str], *, required: bool = True) -> tuple[Path | None, bool]:
    ondk = resolve_ondk(props)
    if ondk is not None:
        return ondk, True

    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_ROOT"):
        val = os.environ.get(var)
        if val:
            return Path(val), False

    if "ndk.dir" in props:
        return Path(props["ndk.dir"]), False

    sdk_raw = props.get("sdk.dir") or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if sdk_raw:
        ndk_parent = Path(sdk_raw) / "ndk"
        if ndk_parent.is_dir():
            versions = sorted(p for p in ndk_parent.iterdir() if p.is_dir())
            if versions:
                return versions[-1], False

    if required:
        fail("Android NDK not found; set ONDK_HOME, ANDROID_NDK_HOME, or ndk.dir in app/local.properties")
    return None, False


def ndk_tool(ndk: Path, name: str, *, cmd_on_windows: bool = False) -> Path:
    bin_dir = ndk / "toolchains" / "llvm" / "prebuilt" / host_prebuilt_tag() / "bin"
    if IS_WINDOWS:
        suffix = ".cmd" if cmd_on_windows else ".exe"
        candidate = bin_dir / f"{name}{suffix}"
        if candidate.is_file():
            return candidate
    return bin_dir / name


def resolve_cargo() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    home_cargo = Path.home() / ".cargo" / "bin" / ("cargo.exe" if IS_WINDOWS else "cargo")
    if home_cargo.is_file():
        return str(home_cargo)
    return "cargo"


def gradlew_cmd() -> list[str]:
    wrapper = APP_DIR / ("gradlew.bat" if IS_WINDOWS else "gradlew")
    if not wrapper.is_file():
        fail(f"Gradle wrapper not found at {wrapper}")
    return [str(wrapper)]


def parse_makefile_srcs(variable: str, suffix: str) -> list[str]:
    text = (USERSPACE_DIR / "Makefile").read_text(encoding="utf-8")
    match = re.search(
        rf"^{re.escape(variable)}\s*:=\s*(.*?)(?:\n\s*\n|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if not match:
        fail(f"Failed to parse {variable} from userspace/Makefile")
    raw = match.group(1).replace("\\\n", " ")
    return [tok.strip() for tok in raw.split() if tok.strip().endswith(suffix)]


def parse_makefile_cxx_srcs() -> list[str]:
    return parse_makefile_srcs("CXX_SRCS", ".cpp")


def parse_makefile_c_srcs() -> list[str]:
    return parse_makefile_srcs("C_SRCS", ".c")


def parse_makefile_asm_srcs() -> list[str]:
    return parse_makefile_srcs("ASM_SRCS", ".S")


NATIVE_CXXFLAGS = [
    "-O2",
    "-flto",
    "-Wall",
    "-Wextra",
    "-Wconversion",
    "-Wsign-conversion",
    "-Wno-unused-parameter",
    "-Wno-sign-compare",
    "-Wno-unused-function",
    "-Icore",
    "-std=c++23",
    "-fno-rtti",
]
NATIVE_LDFLAGS = ["-fPIE", "-pie", "-pthread", "-flto", "-static-libstdc++"]


def newest_header_mtime() -> float:
    core = USERSPACE_DIR / "core"
    mtimes = [
        p.stat().st_mtime
        for p in core.rglob("*")
        if p.is_file() and p.suffix in (".h", ".hpp") and "tests" not in p.parts
    ]
    return max(mtimes, default=0.0)


def run_checked(cmd: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> tuple[int, str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=merged_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode, proc.stdout


def cmd_userspace(args: argparse.Namespace) -> None:
    props = read_local_properties()
    ndk, _ = resolve_ndk(props, required=True)
    assert ndk is not None
    api = str(args.api)
    cxx = str(ndk_tool(ndk, "clang++"))
    cc = str(ndk_tool(ndk, f"aarch64-linux-android{api}-clang", cmd_on_windows=True))
    target_flag = f"--target=aarch64-linux-android{api}"
    sources = parse_makefile_cxx_srcs()
    c_sources = parse_makefile_c_srcs()
    asm_sources = parse_makefile_asm_srcs()
    hdr_mtime = newest_header_mtime()
    makefile_mtime = (USERSPACE_DIR / "Makefile").stat().st_mtime

    native_out = BUILD_DIR / "native"
    objs: list[Path] = []
    compile_jobs: list[tuple[str, Path, list[str]]] = []

    for rel in sources:
        src_path = USERSPACE_DIR / rel
        obj_path = native_out / Path(rel).with_suffix(".o")
        objs.append(obj_path)
        need_build = (
            not obj_path.is_file()
            or obj_path.stat().st_mtime < max(src_path.stat().st_mtime, hdr_mtime, makefile_mtime)
        )
        if need_build:
            obj_path.parent.mkdir(parents=True, exist_ok=True)
            compile_jobs.append(
                (rel, obj_path, [cxx, target_flag, *NATIVE_CXXFLAGS, "-c", rel, "-o", str(obj_path)])
            )

    cflags = [
        "-O2", "-flto", "-std=gnu11", "-Wall", "-Wextra",
        "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-sign-compare",
        "-Icore", "-Icore/session/backend/dirty_frag",
    ]
    for rel in c_sources:
        src_path = USERSPACE_DIR / rel
        obj_path = native_out / Path(rel).with_suffix(".o")
        objs.append(obj_path)
        need_build = (
            not obj_path.is_file()
            or obj_path.stat().st_mtime < max(src_path.stat().st_mtime, hdr_mtime, makefile_mtime)
        )
        if need_build:
            obj_path.parent.mkdir(parents=True, exist_ok=True)
            compile_jobs.append((rel, obj_path, [cc, target_flag, *cflags, "-c", rel, "-o", str(obj_path)]))

    for rel in asm_sources:
        src_path = USERSPACE_DIR / rel
        obj_path = native_out / Path(rel).with_suffix(".o")
        objs.append(obj_path)
        need_build = (
            not obj_path.is_file()
            or obj_path.stat().st_mtime < max(src_path.stat().st_mtime, makefile_mtime)
        )
        if need_build:
            obj_path.parent.mkdir(parents=True, exist_ok=True)
            compile_jobs.append((rel, obj_path, [cc, "-Icore/session/backend/dirty_frag", "-c", rel, "-o", str(obj_path)]))

    total_sources = len(sources) + len(c_sources) + len(asm_sources)
    if compile_jobs:
        print(f"+ [userspace] compiling {len(compile_jobs)}/{total_sources} native units (API {api})...", flush=True)

        def _compile(job: tuple[str, Path, list[str]]) -> tuple[str, int, str]:
            rel, _, cmd = job
            rc, out = run_checked(cmd, cwd=USERSPACE_DIR)
            return rel, rc, out

        failed = False
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
            for rel, rc, out in pool.map(_compile, compile_jobs):
                if out.strip():
                    print(out, end="" if out.endswith("\n") else "\n", flush=True)
                if rc != 0:
                    print(f"error: failed to compile {rel} (rc={rc})", file=sys.stderr)
                    failed = True
        if failed:
            sys.exit(1)

    built = native_out / "lsprivilege"
    newest_obj = max((o.stat().st_mtime for o in objs), default=0.0)
    if not built.is_file() or built.stat().st_mtime < max(newest_obj, makefile_mtime):
        built.parent.mkdir(parents=True, exist_ok=True)
        run(
            [cxx, target_flag, *(str(o) for o in objs), *NATIVE_LDFLAGS, "-o", str(built)],
            cwd=USERSPACE_DIR,
        )

    if not args.no_stage:
        JNILIBS_ARM64.mkdir(parents=True, exist_ok=True)
        staged = JNILIBS_ARM64 / "liblsprivilege.so"
        shutil.copy2(built, staged)
        strip = ndk_tool(ndk, "llvm-strip")
        run([str(strip), "--strip-all", str(staged)])


def cmd_extract(args: argparse.Namespace) -> None:
    cargo = resolve_cargo()
    features: list[str] = ["--features", ",".join(args.features)] if args.features else []

    if not args.android:
        run([cargo, "build", "--release", *features], cwd=EXTRACT_DIR)
        return

    props = read_local_properties()
    ndk, is_ondk = resolve_ndk(props, required=True)
    assert ndk is not None
    api = str(args.api)
    clang = ndk_tool(ndk, f"aarch64-linux-android{api}-clang", cmd_on_windows=True)
    ar = ndk_tool(ndk, "llvm-ar")

    cmd = [cargo]
    if is_ondk:
        cmd.append("+ondk")
    cmd += ["build", "--release", "--target", "aarch64-linux-android", *features]
    if is_ondk:
        cmd += ["-Z", "build-std=std,panic_abort", "-Z", "build-std-features=optimize_for_size"]

    env = {
        "CC_aarch64_linux_android": str(clang),
        "AR_aarch64_linux_android": str(ar),
        "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER": str(clang),
        "RUSTFLAGS": "-C force-unwind-tables=no -C link-arg=-Wl,--icf=all",
    }
    if is_ondk:
        env["RUSTC_BOOTSTRAP"] = "1"

    run(cmd, cwd=EXTRACT_DIR, env=env)

    built = BUILD_DIR / "extract" / "aarch64-linux-android" / "release" / "lsprivilege-extract"
    if not args.no_stage:
        JNILIBS_ARM64.mkdir(parents=True, exist_ok=True)
        shutil.copy2(built, JNILIBS_ARM64 / "libextract.so")


def cmd_apk(args: argparse.Namespace) -> None:
    download_ksud()
    if not args.skip_native:
        cmd_userspace(argparse.Namespace(api=args.api, no_stage=False))
        cmd_extract(argparse.Namespace(api=args.api, android=True, features=[], no_stage=False))

    task = "assembleRelease" if args.release else "assembleDebug"
    gradle_args = list(args.gradle_arg or [])
    if args.no_daemon:
        gradle_args.append("--no-daemon")
    run([*gradlew_cmd(), task, *gradle_args], cwd=APP_DIR)


def cmd_profiles(args: argparse.Namespace) -> None:
    extra = ["--no-daemon"] if args.no_daemon else []
    run([*gradlew_cmd(), ":profile-core:exportKernelProfiles", *extra], cwd=APP_DIR)


def cmd_test(args: argparse.Namespace) -> None:
    any_selected = args.native or args.dataflow or args.kotlin or args.rust
    run_native = args.native or not any_selected
    run_dataflow = args.dataflow or not any_selected
    run_kotlin = args.kotlin or not any_selected
    run_rust = args.rust or not any_selected

    if run_native:
        run(["make", "-C", str(USERSPACE_DIR), "native-host-tests"])
    if run_dataflow:
        run(["make", "-C", str(USERSPACE_DIR), "host-attack-dataflow-test"])
    if run_kotlin:
        download_ksud()
        extra = ["--no-daemon"] if args.no_daemon else []
        run([*gradlew_cmd(), ":profile-core:test", "testDebugUnitTest", *extra], cwd=APP_DIR)
    if run_rust:
        features = ["--features", ",".join(args.features)] if args.features else []
        run([resolve_cargo(), "test", "--release", *features], cwd=EXTRACT_DIR)


def resolve_clang_tidy(primary_ndk: Path, props: dict[str, str]) -> tuple[Path, Path]:
    ndk_candidates: list[Path] = [primary_ndk]
    for var in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "ANDROID_NDK_LATEST_HOME", "NDK_ROOT"):
        val = os.environ.get(var)
        if val:
            ndk_candidates.append(Path(val))
    sdk_raw = props.get("sdk.dir") or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if sdk_raw:
        ndk_parent = Path(sdk_raw) / "ndk"
        if ndk_parent.is_dir():
            for ver in sorted((p for p in ndk_parent.iterdir() if p.is_dir()), reverse=True):
                ndk_candidates.append(ver)
    prebuilt = host_prebuilt_tag()
    for cand_ndk in ndk_candidates:
        tidy = ndk_tool(cand_ndk, "clang-tidy")
        if tidy.is_file():
            sysroot = cand_ndk / "toolchains" / "llvm" / "prebuilt" / prebuilt / "sysroot"
            return tidy, sysroot
    on_path = shutil.which("clang-tidy")
    if on_path:
        sysroot = primary_ndk / "toolchains" / "llvm" / "prebuilt" / prebuilt / "sysroot"
        return Path(on_path), sysroot
    fail("clang-tidy not found in NDK or PATH")
    raise AssertionError("unreachable")


def cmd_lint(args: argparse.Namespace) -> None:
    props = read_local_properties()
    ndk, _ = resolve_ndk(props, required=True)
    assert ndk is not None
    api = str(args.api)
    tidy_path, sysroot = resolve_clang_tidy(ndk, props)
    tidy = str(tidy_path)
    sources = parse_makefile_cxx_srcs()
    print(f"+ [userspace] running clang-tidy on {len(sources)} C++ units (API {api})...", flush=True)

    def _tidy(rel: str) -> tuple[str, int, str]:
        cmd = [
            tidy,
            rel,
            "--warnings-as-errors=*",
            "--",
            "-std=c++23",
            "-fno-rtti",
            "-Icore",
            f"--target=aarch64-linux-android{api}",
            f"--sysroot={sysroot.as_posix()}",
                ]
        rc, out = run_checked(cmd, cwd=USERSPACE_DIR)
        return rel, rc, out

    failed = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
        for rel, rc, out in pool.map(_tidy, sources):
            if rc != 0:
                if out.strip():
                    print(out, end="" if out.endswith("\n") else "\n", flush=True)
                print(f"error: clang-tidy failed on {rel} (rc={rc})", file=sys.stderr)
                failed = True
    if failed:
        sys.exit(1)
    print(f"clang-tidy: 0 findings ({len(sources)} files)")

    if args.rust:
        run([resolve_cargo(), "clippy", "--all-targets", "--", "-D", "warnings"], cwd=EXTRACT_DIR)


def cmd_compile_db(args: argparse.Namespace) -> None:
    props = read_local_properties()
    ndk, _ = resolve_ndk(props, required=False)
    api = str(args.api)
    sources = parse_makefile_cxx_srcs()

    if ndk is not None:
        compiler = str(ndk_tool(ndk, "clang++"))
        sysroot = ndk / "toolchains" / "llvm" / "prebuilt" / host_prebuilt_tag() / "sysroot"
        target_flags = [f"--target=aarch64-linux-android{api}", f"--sysroot={sysroot.as_posix()}"]
    else:
        compiler = "clang++"
        target_flags = [f"--target=aarch64-linux-android{api}"]
        print("note: NDK not found; generated compile_commands.json without --sysroot", file=sys.stderr)

    entries = []
    for rel in sources:
        src_path = USERSPACE_DIR / rel
        obj_path = BUILD_DIR / "native" / Path(rel).with_suffix(".o")
        entries.append(
            {
                "directory": str(USERSPACE_DIR),
                "file": str(src_path),
                "output": str(obj_path),
                "arguments": [compiler, *target_flags, *NATIVE_CXXFLAGS, "-c", rel, "-o", str(obj_path)],
            }
        )

    out_path = Path(args.out) if args.out else BUILD_DIR / "compile_commands.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path} ({len(entries)} entries)")


def cmd_clean(_: argparse.Namespace) -> None:
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)
        print(f"removed {BUILD_DIR}")
    else:
        print(f"{BUILD_DIR} does not exist")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LSPrivilege root build orchestrator")
    parser.add_argument(
        "--api",
        type=int,
        default=int(os.environ.get("API", DEFAULT_API)),
        help=f"Android NDK API level (default: {DEFAULT_API})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_userspace = sub.add_parser(
        "userspace", help="Build userspace binary and stage stripped liblsprivilege.so"
    )
    p_userspace.add_argument(
        "--no-stage", action="store_true", help="Do not copy/strip into build/jniLibs"
    )
    p_userspace.set_defaults(func=cmd_userspace)

    p_extract = sub.add_parser("extract", help="Build Rust kernel offset extractor")
    p_extract.add_argument("--android", action="store_true", help="Cross-compile for aarch64-linux-android")
    p_extract.add_argument("--features", action="append", default=[], help="Cargo features to enable")
    p_extract.add_argument("--no-stage", action="store_true", help="Do not copy into build/jniLibs")
    p_extract.set_defaults(func=cmd_extract)

    p_apk = sub.add_parser("apk", help="Build native binary and Android APK")
    p_apk.add_argument("--release", action="store_true", help="Build release APK (default: debug)")
    p_apk.add_argument("--skip-native", action="store_true", help="Skip native & Android extractor build")
    p_apk.add_argument("--no-daemon", action="store_true", help="Pass --no-daemon to Gradle")
    p_apk.add_argument("--gradle-arg", action="append", default=[], help="Extra argument forwarded to Gradle")
    p_apk.set_defaults(func=cmd_apk)

    p_profiles = sub.add_parser("profiles", help="Export bundled HOCON profiles to PRIV1 .bin")
    p_profiles.add_argument("--no-daemon", action="store_true", help="Pass --no-daemon to Gradle")
    p_profiles.set_defaults(func=cmd_profiles)

    p_test = sub.add_parser("test", help="Run test suites (default: all)")
    p_test.add_argument("--native", action="store_true", help="Run userspace C++ host unit tests")
    p_test.add_argument("--dataflow", action="store_true", help="Run userspace attack-dataflow host tests")
    p_test.add_argument("--kotlin", action="store_true", help="Run :profile-core and app JVM tests")
    p_test.add_argument("--rust", action="store_true", help="Run tools/extract_rs cargo tests")
    p_test.add_argument("--features", action="append", default=[], help="Cargo features for Rust tests")
    p_test.add_argument("--no-daemon", action="store_true", help="Pass --no-daemon to Gradle")
    p_test.set_defaults(func=cmd_test)

    p_lint = sub.add_parser("lint", help="Run clang-tidy (and optionally cargo clippy)")
    p_lint.add_argument("--rust", action="store_true", help="Also run cargo clippy")
    p_lint.set_defaults(func=cmd_lint)

    p_db = sub.add_parser("compile-db", help="Generate build/compile_commands.json from userspace/Makefile")
    p_db.add_argument("--out", help="Output path (default: build/compile_commands.json)")
    p_db.set_defaults(func=cmd_compile_db)

    p_clean = sub.add_parser("clean", help="Delete the root build/ directory")
    p_clean.set_defaults(func=cmd_clean)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
