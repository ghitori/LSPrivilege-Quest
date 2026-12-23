#!/usr/bin/env python3
"""Extract fixed UAR offsets from Quest 3 ROM payloads and emit configs.

The script selectively reads only the boot partition from each OTA ZIP via
HTTP Range requests, extracts the ARM64 kernel, converts it to an ELF with
vmlinux-to-elf, and resolves the fixed UAR symbol/struct offsets from the
recovered ELF symbol table and embedded BTF.

Runtime-only parameters (trace event IDs, slab allocation geometry, KASLR
slide, etc.) are intentionally not parsed from the ROM.  They are copied from
the verified Quest 3 baseline profile and marked in each generated profile.
"""
from __future__ import annotations

import argparse
import base64
import bz2
import csv
import io
import json
import lzma
import os
import struct
import subprocess
import sys
import shutil
import threading
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from elftools.elf.elffile import ELFFile

BASE_ADDRESS_DEFAULT = 0xFFFFFFC008000000
UA = "quest3-uar-config-generator/1.0"

# Verified Quest 3 runtime/exploit constants.  These are not fixed ROM
# offsets and are kept as a baseline until verified on the specific device.
RUNTIME_BASELINE = {
    "prepare_creds_callsite_off": 0x24,
    "kaslr_align": 0x200000,
    "kaslr_max_slide": 0x3000000000,
    "direct_map_base": 0xFFFFFF8000000000,
    "page_offset": 0xFFFFFF8000000000,
    "base_mask": 0x7FFF,
    "memstart_align": 0x40000000,
    "event_inet_sock_set_state": 806,
    "event_kmem_cache_alloc": 214,
    "event_mm_page_alloc": 221,
    "tcpv6_object_bytes": 2560,
    "tcpv6_objects_per_slab": 12,
    "uds_order": 3,
    "uds_gfp": 0x5428C0,
    "uds_header_len": 16000,
    "fake_skb": 0x40,
    "fake_shinfo": 0x300,
    "fake_sock": 0x800,
    "fake_proto": 0xC00,
    "fake_dummy": 0x1000,
}

FIXED_ROUTE_ORDER = [
    "sock_rfree_jt", "sock_wfree_jt", "selinux_state", "init_task",
    "prepare_creds", "prepare_creds_callsite_off",
    "task_tasks", "task_tasks_prev", "task_cred",
    "cred_uid", "cred_gid", "cred_euid", "cred_egid", "cred_fsuid",
    "cred_fsgid", "cred_cap_prm", "cred_cap_eff",
    "sock_rmem_alloc", "sock_sk_prot", "sock_sk_forward_alloc",
    "sock_sk_wmem_alloc", "proto_memory_allocated",
    "skb_sk", "skb_destructor", "skb_truesize", "skb_users", "skb_head",
    "skb_end", "skb_cloned", "skb_active_extensions", "skb_fclone_ref",
    "skb_shinfo_dataref",
    "ipv6_pinfo_acl", "ipv6_pinfo_opt", "ipv6_pinfo_pktoptions",
    "ipv6_pinfo_rxpmtu",
    "tcpv6_object_bytes", "tcpv6_objects_per_slab", "off_tcp6_pinfo",
    "tcpv6_req_bytes",
]


class RangeReader:
    def __init__(self, url: str):
        self.url = url
        self.size = self._head_size()
        if not self.size:
            data = self._get(0, 1)
            # Range response not needed for size; fall back to Content-Length
            if not self.size:
                raise RuntimeError(f"cannot determine remote size for {url}")

    def _request(self, start: int, end: int) -> bytes:
        last = None
        for attempt in range(4):
            req = urllib.request.Request(
                self.url,
                headers={
                    "User-Agent": UA,
                    "Range": f"bytes={start}-{end}",
                    "Accept-Encoding": "identity",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    data = resp.read()
                    if resp.status == 206:
                        return data[: end - start + 1]
                    if resp.status == 200:
                        if start == 0 and len(data) <= end - start + 1:
                            return data
                        if len(data) >= end + 1:
                            return data[start:end + 1]
                        raise RuntimeError("server ignored Range request")
                    raise RuntimeError(f"HTTP {resp.status}")
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1 + attempt)
        raise RuntimeError(f"range request failed {start}-{end}: {last}")

    def _head_size(self) -> int:
        req = urllib.request.Request(self.url, method="HEAD", headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                value = resp.headers.get("Content-Length")
                return int(value) if value else 0
        except Exception:  # noqa: BLE001
            return 0

    def _get(self, start: int, length: int) -> bytes:
        return self._request(start, start + length - 1)

    def read(self, start: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if start < 0 or start + length > self.size:
            raise RuntimeError(f"read out of range {start}+{length}/{self.size}")
        out = bytearray()
        pos = start
        remaining = length
        # Some CDNs cap a single range; request in 16 MiB chunks.
        while remaining > 0:
            chunk = min(remaining, 16 * 1024 * 1024)
            out += self._request(pos, pos + chunk - 1)
            pos += chunk
            remaining -= chunk
        return bytes(out)


class RemoteRawIO(io.RawIOBase):
    def __init__(self, reader: RangeReader):
        self.reader = reader
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self.pos + offset
        elif whence == io.SEEK_END:
            pos = self.reader.size + offset
        else:
            raise ValueError("bad whence")
        self.pos = max(0, pos)
        return self.pos

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.reader.size - self.pos
        size = min(size, self.reader.size - self.pos)
        if size <= 0:
            return b""
        data = self.reader.read(self.pos, size)
        self.pos += len(data)
        return data


def locate_payload_offset(reader: RangeReader) -> int:
    head = reader.read(0, 4)
    if head == b"CrAU":
        return 0
    if head[:4] != b"PK\x03\x04":
        raise RuntimeError("remote file is neither OTA ZIP nor payload.bin")
    rf = RemoteRawIO(reader)
    with zipfile.ZipFile(rf) as zf:
        try:
            info = zf.getinfo("payload.bin")
        except KeyError as exc:
            raise RuntimeError("OTA ZIP has no payload.bin") from exc
        if info.compress_type != zipfile.ZIP_STORED:
            raise RuntimeError("payload.bin must be stored uncompressed")
        offset = info.header_offset
        lh = reader.read(offset, 30)
        if lh[:4] != b"PK\x03\x04":
            raise RuntimeError("bad payload.bin local header")
        name_len = struct.unpack_from("<H", lh, 26)[0]
        extra_len = struct.unpack_from("<H", lh, 28)[0]
        return offset + 30 + name_len + extra_len


def read_varint(buf: bytes, pos: int, end: int):
    value = 0
    shift = 0
    start = pos
    while pos < end and shift <= 63:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, pos - start
        shift += 7
    return None


def scan_proto(buf: bytes, start: int, end: int, visit):
    pos = start
    while pos < end:
        got = read_varint(buf, pos, end)
        if not got:
            break
        tag, n = got
        pos += n
        wire = tag & 7
        field = tag >> 3
        if wire == 0:
            got = read_varint(buf, pos, end)
            if not got:
                break
            val, n = got
            pos += n
            if not visit(field, wire, val, 0, 0):
                return
        elif wire == 1:
            if pos + 8 > end:
                break
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
            if not visit(field, wire, val, 0, 0):
                return
        elif wire == 2:
            got = read_varint(buf, pos, end)
            if not got:
                break
            length, n = got
            pos += n
            if length < 0 or pos + length > end:
                break
            ds, de = pos, pos + length
            pos = de
            if not visit(field, wire, length, ds, de):
                return
        elif wire == 5:
            if pos + 4 > end:
                break
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            if not visit(field, wire, val, 0, 0):
                return
        else:
            break


def parse_payload(reader: RangeReader, payload_start: int):
    header = reader.read(payload_start, 24)
    if header[:4] != b"CrAU":
        raise RuntimeError("invalid payload magic")
    manifest_size = struct.unpack_from(">Q", header, 12)[0]
    sig_size = struct.unpack_from(">I", header, 20)[0]
    if manifest_size <= 0 or manifest_size > 64 * 1024 * 1024:
        raise RuntimeError(f"invalid manifest size {manifest_size}")
    manifest = reader.read(payload_start + 24, manifest_size)
    data_base = payload_start + 24 + manifest_size + sig_size
    block_size = 4096
    partitions = {}
    # Top-level fields: 3 block_size, 13 PartitionUpdate
    def top(field, wire, num, ds, de):
        nonlocal block_size
        if field == 3 and wire == 0:
            block_size = int(num)
        elif field == 13 and wire == 2:
            name = ""
            ops = []
            def part(pf, pw, pn, pds, pde):
                nonlocal name
                if pf == 1 and pw == 2:
                    name = manifest[pds:pde].decode("utf-8", "replace")
                elif pf == 8 and pw == 2:
                    op = parse_op(manifest, pds, pde)
                    if op:
                        ops.append(op)
                return True
            scan_proto(manifest, ds, de, part)
            if name:
                partitions[name] = ops
        return True
    scan_proto(manifest, 0, len(manifest), top)
    return {
        "block_size": block_size if block_size > 0 else 4096,
        "partitions": partitions,
        "data_base": data_base,
    }


def parse_op(buf: bytes, start: int, end: int):
    op = {"type": 0, "data_offset": 0, "data_length": 0, "extents": []}
    def visit(field, wire, num, ds, de):
        if field == 1 and wire == 0:
            op["type"] = int(num)
        elif field == 2 and wire == 0:
            op["data_offset"] = int(num)
        elif field == 3 and wire == 0:
            op["data_length"] = int(num)
        elif field == 6 and wire == 2:
            sb = nb = 0
            def ext(ef, ew, en, eds, ede):
                nonlocal sb, nb
                if ef == 1 and ew == 0:
                    sb = int(en)
                elif ef == 2 and ew == 0:
                    nb = int(en)
                return True
            scan_proto(buf, ds, de, ext)
            if nb > 0:
                op["extents"].append((sb, nb))
        return True
    scan_proto(buf, start, end, visit)
    return op if op["extents"] else None


def extract_boot_from_rom(url: str, out_boot: Path):
    reader = RangeReader(url)
    payload_start = locate_payload_offset(reader)
    meta = parse_payload(reader, payload_start)
    ops = meta["partitions"].get("boot")
    if not ops:
        raise RuntimeError("payload has no boot partition")
    block_size = meta["block_size"]
    total = 0
    for op in ops:
        for sb, nb in op["extents"]:
            total = max(total, (sb + nb) * block_size)
    boot = bytearray(total)

    def op_overlaps(op, lo, hi):
        for sb, nb in op["extents"]:
            s = sb * block_size
            e = (sb + nb) * block_size
            if s < hi and e > lo:
                return True
        return False

    def download_ops(indices):
        selected = [idx for idx in sorted(set(indices)) if ops[idx]["data_length"] > 0
                    and ops[idx]["type"] not in (6, 7)]
        if not selected:
            return
        blob = b""
        blob_start = 0
        blob_end = 0
        total_data = sum(ops[idx]["data_length"] for idx in selected)
        blob_start = min(ops[idx]["data_offset"] for idx in selected)
        blob_end = max(ops[idx]["data_offset"] + ops[idx]["data_length"] for idx in selected)
        if blob_end - blob_start <= total_data + 16 * 1024 * 1024:
            blob = reader.read(meta["data_base"] + blob_start, blob_end - blob_start)
        for idx in selected:
            op = ops[idx]
            typ = op["type"]
            if typ not in (0, 1, 8):
                raise RuntimeError(f"unsupported payload op type {typ} for boot")
            if blob:
                o = op["data_offset"] - blob_start
                raw = blob[o:o + op["data_length"]]
            else:
                raw = reader.read(meta["data_base"] + op["data_offset"], op["data_length"])
            if typ == 0:
                data = raw
            elif typ == 1:
                data = bz2.decompress(raw)
            else:
                data = lzma.decompress(raw)
            pos = 0
            for sb, nb in op["extents"]:
                off = sb * block_size
                length = nb * block_size
                chunk = data[pos:pos + length]
                if len(chunk) != length:
                    raise RuntimeError(f"short decompressed data: {len(chunk)} != {length}")
                boot[off:off + length] = chunk
                pos += length

    # First fetch only the ops overlapping the boot header (typically one),
    # read kernel size, then skip ramdisk ops entirely.
    header_ops = [i for i, op in enumerate(ops) if op_overlaps(op, 0, 8192)] or [0]
    download_ops(header_ops)
    if boot[:8] != b"ANDROID!":
        raise RuntimeError("extracted boot partition has no Android boot magic")
    header_version = struct.unpack_from("<I", boot, 40)[0]
    page_size = 4096 if header_version >= 3 else (struct.unpack_from("<I", boot, 36)[0] or 2048)
    kernel_size = struct.unpack_from("<I", boot, 8)[0]
    if kernel_size <= 0:
        raise RuntimeError(f"invalid boot kernel size {kernel_size}")
    kernel_end = page_size + kernel_size
    need = set(header_ops)
    for i, op in enumerate(ops):
        if op_overlaps(op, 0, kernel_end):
            need.add(i)
    download_ops(need)
    if boot[:8] != b"ANDROID!":
        raise RuntimeError("extracted boot partition has no Android boot magic")
    out_boot.write_bytes(boot)
    return len(boot)

def extract_kernel_from_boot(boot_path: Path, out_kernel: Path):
    data = boot_path.read_bytes()
    if data[:8] != b"ANDROID!":
        raise RuntimeError("not an Android boot image")
    header_version = struct.unpack_from("<I", data, 40)[0]
    if header_version >= 3:
        page_size = 4096
    else:
        page_size = struct.unpack_from("<I", data, 36)[0] or 2048
    kernel_size = struct.unpack_from("<I", data, 8)[0]
    if kernel_size <= 0 or page_size + kernel_size > len(data):
        raise RuntimeError(f"invalid boot kernel size {kernel_size}")
    kernel = data[page_size:page_size + kernel_size]
    # Quest 3 ROMs use a raw ARM64 Image.  Reject compressed kernels clearly.
    if kernel[0x38:0x3c] != b"ARMd":
        if kernel[:2] == b"\x1f\x8b":
            import gzip
            kernel = gzip.decompress(kernel)
        else:
            raise RuntimeError("boot kernel is not a raw ARM64 Image (unsupported compression)")
    out_kernel.write_bytes(kernel)
    # Kernel release string
    release = None
    pos = 0
    marker = b"Linux version "
    while True:
        idx = kernel.find(marker, pos)
        if idx < 0:
            break
        pos = idx + len(marker)
        rest = kernel[pos:]
        end = len(rest)
        for i, ch in enumerate(rest):
            if ch in (0, 10, 13, 32):
                end = i
                break
        cand = rest[:end].decode("ascii", "replace")
        if "%" in cand:
            continue
        parts = cand.split(".")
        if len(parts) >= 3:
            try:
                int(parts[0]); int(parts[1]); int(parts[2].split("-")[0])
            except ValueError:
                continue
            release = cand
            break
    return release


# ---- BTF -------------------------------------------------------------------
def find_embedded_btf(kernel: bytes):
    sig = bytes.fromhex("9feb0100") + struct.pack("<I", 24)
    best = None
    pos = 0
    while True:
        pos = kernel.find(sig, pos)
        if pos < 0:
            break
        if pos + 24 > len(kernel):
            break
        magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
            "<HBBIIIII", kernel, pos
        )
        if magic != 0xEB9F or ver != 1 or hdr_len < 24:
            pos += 1
            continue
        total = hdr_len + max(type_off + type_len, str_off + str_len)
        if total <= hdr_len or pos + total > len(kernel):
            pos += 1
            continue
        if str_len and kernel[pos + hdr_len + str_off] == 0 and str_off + str_len >= type_off + type_len:
            s = pos + hdr_len + str_off + str_len
            scan = s
            while scan < len(kernel) and scan - s < (1 << 20):
                b = kernel[scan]
                if b == 0:
                    if scan + 1 < len(kernel) and 0x20 <= kernel[scan + 1] < 0x7F:
                        scan += 1
                        continue
                    break
                if 0x20 <= b < 0x7F:
                    nxt = kernel.find(b"\0", scan, min(scan + 256, len(kernel)))
                    if nxt >= 0:
                        scan = nxt
                        continue
                    break
                break
            if scan > s:
                total = max(total, scan - pos)
        blob = kernel[pos:pos + total]
        if best is None or len(blob) > len(best):
            best = blob
        pos += 1
    return best


class BTF:
    def __init__(self, blob: bytes):
        magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
            "<HBBIIIII", blob, 0
        )
        self.types_raw = blob[hdr_len + type_off:hdr_len + type_off + type_len]
        self.strings = blob[hdr_len + str_off:]
        self.types = {}
        self.by_name = {}
        self.parse()

    def s(self, off):
        if off == 0:
            return ""
        end = self.strings.find(b"\0", off)
        if end < 0:
            end = len(self.strings)
        return self.strings[off:end].decode("utf-8", "replace")

    def parse(self):
        tr = self.types_raw
        cur = 0
        tid = 1
        fixed = {
            1: 4, 2: 0, 3: 12, 4: None, 5: None, 6: 8, 7: 0, 8: 0,
            9: 0, 10: 0, 11: 0, 12: 0, 13: 8, 14: 4, 15: 12, 16: 0,
            17: 8, 18: 0, 19: 12,
        }
        while cur < len(tr):
            name_off, info, size_or_type = struct.unpack_from("<III", tr, cur)
            cur += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            name = self.s(name_off)
            members = []
            if kind in (4, 5):
                for _ in range(vlen):
                    no, mt, off = struct.unpack_from("<III", tr, cur)
                    cur += 12
                    members.append((self.s(no), mt, off & 0xFFFFFF))
            elif kind == 6:
                cur += vlen * 8
            elif kind == 19:
                cur += vlen * 12
            else:
                unit = fixed.get(kind)
                if unit is None:
                    raise RuntimeError(f"unsupported BTF kind {kind}")
                cur += unit * vlen if kind in (13, 15) else unit
            self.types[tid] = (kind, name, size_or_type, members)
            self.by_name.setdefault(name, []).append(tid)
            tid += 1

    def deref(self, tid):
        for _ in range(20):
            t = self.types.get(tid)
            if not t or t[0] not in (8, 9, 10, 11, 18):
                return tid
            tid = t[2]
        return tid

    def struct_type(self, name):
        ids = [i for i in self.by_name.get(name, []) if self.types[i][0] in (4, 5)]
        if not ids:
            return None
        return max(ids, key=lambda i: self.types[i][2])

    def field(self, struct_name, path):
        tid = self.struct_type(struct_name)
        if tid is None:
            return None
        return self._field(tid, path, 0)

    def _field(self, tid, path, base_bits):
        tid = self.deref(tid)
        if tid not in self.types:
            return None
        kind, name, size, members = self.types[tid]
        if kind not in (4, 5):
            return None
        for mname, mt, off in members:
            if mname == path[0]:
                if len(path) == 1:
                    return (base_bits + off) // 8
                got = self._field(mt, path[1:], base_bits + off)
                if got is not None:
                    return got
            elif mname == "":
                got = self._field(mt, path, base_bits + off)
                if got is not None:
                    return got
        return None

    def size(self, name):
        tid = self.struct_type(name)
        return self.types[tid][2] if tid is not None else None


def resolve_btf_fields(kernel: bytes):
    blob = find_embedded_btf(kernel)
    if not blob:
        return {}
    b = BTF(blob)
    out = {}
    def req(name, struct_name, path):
        val = b.field(struct_name, path)
        if val is not None:
            out[name] = val
        return val
    req("task_tasks", "task_struct", ["tasks"])
    tasks = out.get("task_tasks")
    if tasks is not None:
        out["task_tasks_prev"] = tasks + 8
    req("task_cred", "task_struct", ["cred"])
    for key, field in [
        ("cred_uid", "uid"), ("cred_gid", "gid"), ("cred_euid", "euid"),
        ("cred_egid", "egid"), ("cred_fsuid", "fsuid"), ("cred_fsgid", "fsgid"),
        ("cred_cap_prm", "cap_permitted"), ("cred_cap_eff", "cap_effective"),
    ]:
        req(key, "cred", [field])
    req("sock_rmem_alloc", "sock", ["sk_backlog", "rmem_alloc"])
    req("sock_sk_prot", "sock", ["__sk_common", "skc_prot"])
    req("sock_sk_forward_alloc", "sock", ["sk_forward_alloc"])
    req("sock_sk_wmem_alloc", "sock", ["sk_wmem_alloc"])
    req("proto_memory_allocated", "proto", ["memory_allocated"])
    for key, field in [
        ("skb_sk", "sk"), ("skb_destructor", "destructor"),
        ("skb_truesize", "truesize"), ("skb_users", "users"),
        ("skb_head", "head"), ("skb_end", "end"),
        ("skb_cloned", "cloned"), ("skb_active_extensions", "active_extensions"),
    ]:
        req(key, "sk_buff", [field])
    req("skb_shinfo_dataref", "skb_shared_info", ["dataref"])
    skb_size = b.size("sk_buff")
    if skb_size:
        out["skb_fclone_ref"] = 2 * skb_size
    for key, field in [
        ("ipv6_pinfo_acl", "ipv6_ac_list"), ("ipv6_pinfo_opt", "opt"),
        ("ipv6_pinfo_pktoptions", "pktoptions"), ("ipv6_pinfo_rxpmtu", "rxpmtu"),
    ]:
        req(key, "ipv6_pinfo", [field])
    req("off_tcp6_pinfo", "tcp6_sock", ["inet6"])
    tcp6_size = b.size("tcp6_sock")
    if tcp6_size:
        out["tcpv6_req_bytes"] = tcp6_size
        # slub.c calculate_sizes: align(object_size, 8), add freepointer for
        # SLAB_TYPESAFE_BY_RCU, then align to the 64-byte cache line.
        obj = (tcp6_size + 7) & ~7
        obj += 8
        obj = (obj + 63) & ~63
        out["tcpv6_object_bytes"] = obj
        if obj > 0:
            out["tcpv6_objects_per_slab"] = (4096 << 3) // obj
    return out


# ---- ELF / symbols ---------------------------------------------------------
def parse_elf_symbols(elf_path: Path):
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab") or elf.get_section_by_name(".dynsym")
        if symtab is None:
            raise RuntimeError("ELF has no symbol table")
        symbols = {}
        sections = []
        for sec in elf.iter_sections():
            try:
                addr = sec["sh_addr"]
                size = sec["sh_size"]
                data = sec.data() if size else b""
            except Exception:  # noqa: BLE001
                continue
            if addr and size and data:
                sections.append((addr, addr + size, data))
        for sym in symtab.iter_symbols():
            name = sym.name
            val = sym["st_value"]
            if name and val and name not in symbols:
                symbols[name] = val
    return symbols, sections


def read_section_bytes(sections, addr, length):
    for start, end, data in sections:
        if start <= addr and addr + length <= end:
            off = addr - start
            return data[off:off + length]
    return None


def resolve_symbols_and_callsite(elf_path: Path):
    symbols, sections = parse_elf_symbols(elf_path)
    if "_text" not in symbols:
        raise RuntimeError("ELF is missing _text")
    cfi_count = sum(1 for n in symbols if n.endswith(".cfi_jt"))
    use_cfi = cfi_count > 10
    def pick(candidates):
        for name in candidates:
            if name in symbols:
                return name, symbols[name]
        return None, None
    out = {}
    sock_rfree, _ = pick(
        (["sock_rfree.cfi_jt", "sock_rfree_jt", "sock_rfree"]
         if use_cfi else ["sock_rfree", "sock_rfree_jt", "sock_rfree.cfi_jt"])
    )
    sock_wfree, _ = pick(
        (["__sock_wfree.cfi_jt", "sock_wfree.cfi_jt", "__sock_wfree", "sock_wfree"]
         if use_cfi else ["__sock_wfree", "sock_wfree", "__sock_wfree.cfi_jt", "sock_wfree.cfi_jt"])
    )
    for key, candidates in [
        ("selinux_state", ["selinux_state", "selinux_enforcing"]),
        ("init_task", ["init_task"]),
        ("prepare_creds", ["prepare_creds"]),
    ]:
        name, val = pick(candidates)
        if val:
            out[key] = val
    if sock_rfree:
        out["sock_rfree_jt"] = symbols[sock_rfree]
    if sock_wfree:
        out["sock_wfree_jt"] = symbols[sock_wfree]
    # Find prepare_creds -> kmem_cache_alloc call return offset.
    pc = symbols.get("prepare_creds")
    alloc = symbols.get("kmem_cache_alloc") or symbols.get("__kmem_cache_alloc_node")
    if pc and alloc:
        code = read_section_bytes(sections, pc, 0x200)
        if code:
            for i in range(0, len(code) - 3, 4):
                insn = struct.unpack_from("<I", code, i)[0]
                if (insn & 0xFC000000) == 0x94000000:
                    imm = insn & 0x03FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    target = (pc + i) + imm * 4
                    if target == alloc:
                        out["prepare_creds_callsite_off"] = i + 4
                        break
    return out, {"cfi": use_cfi, "cfi_jt_count": cfi_count, "base": symbols["_text"]}


# ---- Output ---------------------------------------------------------------
def hocon_hex(v):
    return f"0x{v:x}"


def write_profile(out_path: Path, release, build_ids, fixed, fixed_names):
    runtime = dict(RUNTIME_BASELINE)
    # Fixed fields are authoritative from ROM; runtime fields remain baseline
    # comments.  Do not overwrite known fixed extras.
    for k in FIXED_ROUTE_ORDER:
        if k in fixed:
            runtime[k] = fixed[k]
    sources = ", ".join(build_ids)
    lines = [
        "# Generated by tools/quest3_uar/gen_quest3_uar_configs.py",
        f"# Kernel release: {release}",
        f"# Source ROM build: {sources}",
        "# Fixed symbol/struct offsets are derived from the ROM kernel ELF/BTF.",
        "# Runtime-only values (events/slab/exploit layout) use the verified Quest 3 baseline; validate on device.",
        'schema_version = 2',
        f'id = "uar143466-quest3-{build_ids[0]}"',
        'title = "UAR-Quest3 (CVE-2026-143466)"',
        'pipeline {',
        '    frontend = "direct"',
        '    backend = "cve_2026_143466"',
        '}',
        'match {',
        f'    uname_exact = "{release}"',
        f'    build_id = "{build_ids[0]}"',
        '}',
        'strategy {',
        '    tier = "experimental"',
        '    priority = 100',
        '    auto_probe = false',
        '    stop_chain_on_dirty = true',
        '    recommend_shizuku = true',
        '}',
        'route {',
        '    cve_2026_143466 {',
    ]
    for key in FIXED_ROUTE_ORDER:
        if key in fixed:
            lines.append(f"        {key} = {hocon_hex(fixed[key])}")
        elif key in runtime:
            lines.append(f"        {key} = {hocon_hex(runtime[key])}  # runtime baseline")
        else:
            lines.append(f"        {key} = 0  # UNRESOLVED: verify on device")
    # Remaining runtime-only keys not in FIXED_ROUTE_ORDER
    runtime_only = [
        "prepare_creds_callsite_off", "kaslr_align", "kaslr_max_slide",
        "direct_map_base", "page_offset", "base_mask", "memstart_align",
        "event_inet_sock_set_state", "event_kmem_cache_alloc",
        "event_mm_page_alloc", "uds_order", "uds_gfp", "uds_header_len",
        "fake_skb", "fake_shinfo", "fake_sock", "fake_proto", "fake_dummy",
    ]
    emitted = set(FIXED_ROUTE_ORDER)
    for key in runtime_only:
        if key in emitted:
            continue
        if key in fixed:
            lines.append(f"        {key} = {hocon_hex(fixed[key])}")
        else:
            lines.append(f"        {key} = {hocon_hex(runtime[key])}  # runtime baseline")
    lines += ['    }', '}', '']
    out_path.write_text("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--roms", default=str(Path(__file__).with_name("roms.tsv")))
    ap.add_argument("--out-dir", default=str(Path(__file__).with_name("configs")))
    ap.add_argument("--work-dir", default=str(Path(__file__).with_name("cache")))
    ap.add_argument("--seed-dir", default="", help="reuse fixed_offsets.json from prior work")
    ap.add_argument("--base-address", type=lambda x: int(x, 0), default=BASE_ADDRESS_DEFAULT)
    ap.add_argument("--only", action="append", default=[], help="build_id filter")
    ap.add_argument("--jobs", type=int, default=1, help="parallel ROM workers")
    ap.add_argument("--quiet", action="store_true", help="suppress per-ROM progress")
    ap.add_argument("--keep-elf", action="store_true")
    ap.add_argument("--keep-boot", action="store_true")
    args = ap.parse_args()

    def log(msg):
        if not args.quiet:
            print(msg, flush=True)

    rows = list(csv.DictReader(open(args.roms, newline=""), delimiter="\t"))
    if args.only:
        only = set(args.only)
        rows = [r for r in rows if r["build_id"] in only]
    out_dir = Path(args.out_dir)
    work_root = Path(args.work_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_root.mkdir(parents=True, exist_ok=True)
    results_dir = out_dir / ".results"
    results_dir.mkdir(parents=True, exist_ok=True)
    seed_dir = Path(args.seed_dir) if args.seed_dir else None
    prior = {}
    if seed_dir and seed_dir.is_dir():
        for seed in seed_dir.glob("*/fixed_offsets.json"):
            try:
                meta = json.loads(seed.read_text())
                bid = meta.get("build_id") or seed.parent.name
                prior[bid] = {
                    "build_id": bid,
                    "kernel_release": meta["kernel_release"],
                    "fixed": meta["fixed_offsets"],
                    "missing": meta.get("missing_fixed", []),
                    "cfi": meta.get("cfi"),
                    "cfi_jt_count": meta.get("cfi_jt_count"),
                    "base": meta.get("base"),
                }
            except Exception:  # noqa: BLE001
                pass
    for cached in results_dir.glob("*.json"):
        try:
            data = json.loads(cached.read_text())
            if "kernel_release" in data and "fixed" in data:
                prior[data["build_id"]] = data
        except Exception:  # noqa: BLE001
            pass
    lock = threading.Lock()

    def save_result(res):
        if "error" not in res and "fixed" in res:
            (results_dir / f"{res['build_id']}.json").write_text(json.dumps(res) + "\n")

    def process(row):
        bid = row["build_id"]
        wd = work_root / bid
        boot_path = wd / "boot.img"
        kernel_path = wd / "kernel.Image"
        elf_path = wd / "kernel.elf"
        try:
            with lock:
                prev = prior.get(bid)
            if prev is not None:
                log(f"[*] {bid}: reused release={prev['kernel_release']}")
                return prev
            wd.mkdir(parents=True, exist_ok=True)
            log(f"[*] {bid}: download/extract boot")
            if not boot_path.is_file() or boot_path.stat().st_size == 0:
                extract_boot_from_rom(row["url"], boot_path)
            log(f"[*] {bid}: extract kernel")
            release = extract_kernel_from_boot(boot_path, kernel_path)
            if not release:
                raise RuntimeError("cannot determine kernel release")
            log(f"[*] {bid}: kernel release={release}")
            if not elf_path.is_file() or not args.keep_elf:
                log(f"[*] {bid}: vmlinux-to-elf")
                subprocess.run(
                    ["vmlinux-to-elf", "--base-address", hex(args.base_address),
                     str(kernel_path), str(elf_path)],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            symbols, syminfo = resolve_symbols_and_callsite(elf_path)
            btf_fields = resolve_btf_fields(kernel_path.read_bytes())
            fixed = dict(btf_fields)
            fixed.update(symbols)
            missing = [k for k in FIXED_ROUTE_ORDER if k not in fixed]
            if not args.keep_boot:
                boot_path.unlink(missing_ok=True)
            if not args.keep_elf:
                elf_path.unlink(missing_ok=True)
            kernel_path.unlink(missing_ok=True)
            try:
                wd.rmdir()
            except OSError:
                pass
            log(f"[+] {bid}: release={release} fixed={len(fixed)} missing={missing}")
            res = {
                "build_id": bid,
                "kernel_release": release,
                "fixed": fixed,
                "missing": missing,
                "cfi": syminfo["cfi"],
                "cfi_jt_count": syminfo["cfi_jt_count"],
                "base": syminfo["base"],
            }
            with lock:
                save_result(res)
            return res
        except Exception as exc:  # noqa: BLE001
            log(f"[!] {bid}: FAILED: {exc}")
            if not args.keep_boot:
                boot_path.unlink(missing_ok=True)
            if not args.keep_elf:
                elf_path.unlink(missing_ok=True)
            kernel_path.unlink(missing_ok=True)
            try:
                wd.rmdir()
            except OSError:
                pass
            return {"build_id": bid, "error": str(exc)}

    results = []
    jobs = max(1, args.jobs)
    if jobs == 1:
        results = [process(r) for r in rows]
    else:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = [pool.submit(process, r) for r in rows]
            for fut in as_completed(futures):
                results.append(fut.result())

    fixed_dir = out_dir / "fixed_offsets"
    fixed_dir.mkdir(parents=True, exist_ok=True)
    summary_rows = []
    ok_rows = []
    errors = []
    for res in sorted(results, key=lambda x: x["build_id"]):
        bid = res["build_id"]
        if "error" in res:
            errors.append(res)
            summary_rows.append([bid, "", "failed", 0, "", res["error"]])
            continue
        rel = res["kernel_release"]
        fixed = res["fixed"]
        missing = res.get("missing", [])
        conf = out_dir / f"uar143466-quest3-{bid}.conf"
        write_profile(conf, rel, [bid], fixed, [k for k in FIXED_ROUTE_ORDER if k in fixed])
        meta = {
            "build_id": bid,
            "kernel_release": rel,
            "source_build_ids": [bid],
            "source_count": 1,
            "cfi": res.get("cfi"),
            "cfi_jt_count": res.get("cfi_jt_count"),
            "base": res.get("base"),
            "fixed_offsets": fixed,
            "missing_fixed": missing,
        }
        (fixed_dir / f"uar143466-quest3-{bid}.json").write_text(json.dumps(meta, indent=2) + "\n")
        summary_rows.append([bid, rel, "ok", len([k for k in FIXED_ROUTE_ORDER if k in fixed]),
                             ",".join(missing), f"uar143466-quest3-{bid}.conf"])
        ok_rows.append([bid, rel, "ok"])
    with (out_dir / "summary.tsv").open("w", newline="") as sf:
        sw = csv.writer(sf, delimiter="\t")
        sw.writerow(["build_id", "kernel_release", "status", "fixed_fields", "missing_fixed", "config_or_error"])
        for row in summary_rows:
            sw.writerow(row)
    with (out_dir / "builds.tsv").open("w", newline="") as sf:
        sw = csv.writer(sf, delimiter="\t")
        sw.writerow(["build_id", "kernel_release", "status"])
        for row in ok_rows:
            sw.writerow(row)
        for err in sorted(errors, key=lambda x: x["build_id"]):
            sw.writerow([err["build_id"], "", f"failed: {err['error']}"])
    shutil.rmtree(results_dir, ignore_errors=True)
    log(f"[*] done: {len(ok_rows)} build config(s), {len(errors)} error(s)")


if __name__ == "__main__":
    main()
