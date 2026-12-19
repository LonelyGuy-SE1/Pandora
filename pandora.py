#!/usr/bin/env python3
"""Pandora: pre-extraction security inspector and safe streaming extractor for ZIP/TAR."""
import argparse, bz2, json, lzma, os, posixpath, re, shutil
import stat, struct, sys, tarfile, tempfile, unicodedata, zipfile, zlib
from dataclasses import asdict, dataclass

CHUNK, MAX_HOPS, MAX_LINK_BYTES, RATIO_MIN_BYTES = 65536, 16, 4096, 65536
DEFAULT_MAX_BYTES, DEFAULT_MAX_RATIO, DEFAULT_MAX_FILES = 104_857_600, 100.0, 10_000
SEVERITY_RANK = {"CLEAN": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}
BIDI = frozenset(chr(c) for r in (range(0x202A, 0x202F), range(0x2066, 0x206A), (0x200E, 0x200F)) for c in r)
INVIS = frozenset("\u200b\u200c\u200d\ufeff")
NESTED_EXTS = (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz")
DRIVE_RE, UNC_RE = re.compile(r"^[a-zA-Z]:[\\/]"), re.compile(r"^(?:\\\\|//)[^\\/]+[\\/][^\\/]+")
COLORS = {"CRITICAL": "\033[31m", "HIGH": "\033[31m", "WARN": "\033[33m", "CLEAN": "\033[32m", "RESET": "\033[0m"}
ARCHIVE_ERRORS = (tarfile.TarError, zipfile.BadZipFile, EOFError, zlib.error, lzma.LZMAError,
                  bz2.BZ2Error, struct.error, OSError, ValueError, RuntimeError, NotImplementedError)


@dataclass(frozen=True)
class Finding:
    """Single security finding attached to an archive entry or the archive itself."""
    severity: str; code: str; entry: str; detail: str


def is_abs_path(raw: str) -> bool:
    """Return True for POSIX root, Windows drive, or UNC paths."""
    return raw.startswith(("/", "\\")) or bool(DRIVE_RE.match(raw) or UNC_RE.match(raw))


def norm_path(raw: str) -> str:
    """Normalize slash separators and dot segments into a POSIX-style path."""
    return "" if (n := posixpath.normpath(raw.replace("\\", "/"))) == "." else n


def new_entry(name: str, kind: str, size: int) -> dict:
    """Create a normalized entry record for inspection and reporting."""
    return {"name": name, "norm": norm_path(name), "kind": kind, "size": size, "resolved": None, "findings": []}


def add(entry: dict, findings: list[Finding], sev: str, code: str, detail: str) -> None:
    """Append a finding to both the entry and archive-wide findings list."""
    f = Finding(sev, code, entry["name"], detail)
    entry["findings"].append(asdict(f))
    findings.append(f)


def check_chars(text: str, entry: dict, findings: list[Finding], p: str = "") -> None:
    """Flag null bytes, bidi overrides, zero-width chars, and ASCII control chars."""
    if "\x00" in text: add(entry, findings, "CRITICAL", "NULL_BYTE", f"{p}null byte")
    if any(c in BIDI for c in text): add(entry, findings, "HIGH", "UNICODE_BIDI", f"{p}bidi override/isolate char")
    if any(c in INVIS or (c != "\x00" and (ord(c) < 32 or ord(c) == 127)) for c in text):
        add(entry, findings, "WARN", "INVISIBLE_CHAR", f"{p}invisible/control char")


def analyze_path(entry: dict, seen: set[str], folded: dict[str, str], findings: list[Finding]) -> None:
    """Validate entry name for traversal, collisions, control chars, and nested archives."""
    raw, norm = entry["name"], entry["norm"]
    check_chars(raw, entry, findings)
    if is_abs_path(raw): add(entry, findings, "CRITICAL", "ABS_PATH", f"absolute path {raw!r}")
    elif norm == ".." or norm.startswith("../"): add(entry, findings, "CRITICAL", "ZIP_SLIP", f"escapes root: {norm!r}")
    if norm and norm in seen: add(entry, findings, "HIGH", "DUPLICATE_ENTRY", f"duplicate {norm!r}")
    elif norm:
        seen.add(norm)
        key = unicodedata.normalize("NFC", norm).casefold()
        if key in folded and folded[key] != norm:
            add(entry, findings, "WARN", "CASE_COLLISION", f"collides with {folded[key]!r}")
        folded.setdefault(key, norm)
    if entry["kind"] != "dir" and norm.lower().endswith(NESTED_EXTS):
        add(entry, findings, "WARN", "NESTED_ARCHIVE", "nested archive entry")


def resolve_links(path: str, links: dict[str, str]) -> tuple[str, str | None]:
    """Resolve path segments through recorded symlinks up to MAX_HOPS."""
    resolved, rem, hops = [], path.split("/") if path else [], 0
    while rem:
        seg = rem.pop(0)
        if not seg or seg == ".": continue
        if seg == "..":
            if not resolved: return posixpath.normpath(posixpath.join("..", *rem)), "escape"
            resolved.pop()
        elif (cand := "/".join(resolved + [seg])) in links:
            if (hops := hops + 1) > MAX_HOPS: return cand, "loop"
            tgt = links[cand].replace("\\", "/")
            if is_abs_path(tgt): return posixpath.normpath(posixpath.join(tgt, *rem)), "escape"
            rem = tgt.split("/") + rem
        else:
            resolved.append(seg)
    return "/".join(resolved), None


def flag_link(entry: dict, findings: list[Finding], resolved: str, status: str, code: str) -> None:
    """Record a symlink loop or escape finding with its resolved landing path."""
    entry["resolved"] = resolved
    if status == "loop": add(entry, findings, "CRITICAL", "SYMLINK_LOOP", f"loop at {resolved!r}")
    else: add(entry, findings, "CRITICAL", code, f"escapes to {resolved!r}")


def handle_link(entry: dict, tgt: str, links: dict[str, str], findings: list[Finding], hard: bool = False) -> None:
    """Validate symlink or hardlink target and record symlinks for chain analysis."""
    check_chars(tgt, entry, findings, "target: ")
    norm = entry["norm"]
    if not hard and norm: links[norm] = tgt
    if is_abs_path(tgt): return flag_link(entry, findings, tgt, "escape", "SYMLINK_ESCAPE")
    base = "" if hard else posixpath.dirname(norm)
    joined = norm_path(posixpath.join(base, tgt.replace("\\", "/")) if base else tgt)
    if joined == ".." or joined.startswith("../"):
        return flag_link(entry, findings, joined, "escape", "SYMLINK_ESCAPE")
    resolved, status = resolve_links(joined, links)
    if status: flag_link(entry, findings, resolved, status, "SYMLINK_ESCAPE")


def check_chain(entry: dict, links: dict[str, str], findings: list[Finding]) -> None:
    """Resolve a non-symlink entry through known symlinks to catch chain escapes."""
    n = entry["norm"]
    if not links or entry["kind"] == "symlink" or is_abs_path(entry["name"]) or n == ".." or n.startswith("../"):
        return
    resolved, status = resolve_links(n, links)
    if status: flag_link(entry, findings, resolved, status, "SYMLINK_CHAIN_ESCAPE")


def detect_format(path: str) -> str:
    """Identify archive format from magic bytes or ZIP EOCD signature."""
    if not os.path.isfile(path): raise OSError(f"not a regular file: {path}")
    with open(path, "rb") as fh: head = fh.read(8)
    for magic, fmt in ((b"\x1f\x8b", "tar.gz"), (b"BZh", "tar.bz2"), (b"\xfd7zXZ\x00", "tar.xz")):
        if head.startswith(magic): return fmt
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08") or zipfile.is_zipfile(path): return "zip"
    return "tar"


def check_zip_header(raw_fh, info: zipfile.ZipInfo, entry: dict, findings: list[Finding]) -> tuple[int, int]:
    """Verify Local File Header name matches Central Directory and return span."""
    raw_fh.seek(info.header_offset)
    if len(hdr := raw_fh.read(30)) < 30: raise zipfile.BadZipFile("truncated local header")
    sig, nlen, elen = struct.unpack("<4s22xHH", hdr)
    if sig != b"PK\x03\x04": raise zipfile.BadZipFile("invalid local header signature")
    if len(lraw := raw_fh.read(nlen)) < nlen: raise zipfile.BadZipFile("truncated local filename")
    lname = lraw.decode("utf-8" if info.flag_bits & 0x800 else "cp437", "replace")
    if lname != info.filename: add(entry, findings, "CRITICAL", "LFH_MISMATCH", f"LFH says {lname!r}")
    return info.header_offset, info.header_offset + 30 + nlen + elen + info.compress_size


def stream_read(fh, entry: dict, findings: list[Finding], total: int, max_bytes: int,
                declared: int | None = None, check_crc: int | None = None) -> tuple[int, bool]:
    """Stream an archive member in bounded chunks to enforce byte limits and CRC-32."""
    actual, crc = 0, 0
    while buf := fh.read(CHUNK):
        actual += len(buf)
        if total + actual > max_bytes:
            add(entry, findings, "CRITICAL", "BOMB_TOTAL_SIZE", f"exceeds {max_bytes} bytes")
            return actual, True
        if declared is not None and actual > declared:
            add(entry, findings, "CRITICAL", "SPOOFED_SIZE", f"actual > declared {declared}")
            return actual, True
        if check_crc is not None: crc = zlib.crc32(buf, crc)
    if check_crc is not None and (crc & 0xFFFFFFFF) != check_crc:
        add(entry, findings, "HIGH", "CRC_MISMATCH", "CRC-32 mismatch")
    return actual, False


def inspect_zip(path: str, max_bytes: int, max_ratio: float, max_files: int) -> tuple[list[dict], list[Finding]]:
    """Inspect a ZIP archive for header spoofing, overlaps, bombs, and path attacks."""
    entries, findings, seen, folded, links, spans, total = [], [], set(), {}, {}, [], 0
    with zipfile.ZipFile(path, "r") as zf, open(path, "rb") as raw_fh:
        infos = zf.infolist()
        if len(infos) > max_files:
            findings.append(Finding("CRITICAL", "FILE_COUNT_BOMB", "<archive>", f"{len(infos)} > {max_files}"))
            infos = infos[:max_files]
        for info in infos:
            is_link = stat.S_ISLNK(info.external_attr >> 16)
            kind = "symlink" if is_link else ("dir" if info.is_dir() else "file")
            entries.append(entry := new_entry(info.filename, kind, info.file_size))
            analyze_path(entry, seen, folded, findings)
            spans.append((*check_zip_header(raw_fh, info, entry, findings), entry))
            check_chain(entry, links, findings)
            if info.flag_bits & 0x1:
                add(entry, findings, "WARN", "ENCRYPTED", "encrypted entry skipped")
            elif is_link:
                try:
                    with zf.open(info) as fh:
                        handle_link(entry, fh.read(MAX_LINK_BYTES).decode("utf-8", "replace"), links, findings)
                except zipfile.BadZipFile as exc:
                    if "CRC-32" not in str(exc): raise
                    add(entry, findings, "HIGH", "CRC_MISMATCH", "CRC-32 mismatch")
            elif kind == "file":
                spoofed = info.compress_size == 0 and info.file_size > 0
                if spoofed: add(entry, findings, "CRITICAL", "SPOOFED_SIZE", "zero compressed with nonzero size")
                if info.file_size >= RATIO_MIN_BYTES and info.compress_size > 0:
                    if (ratio := info.file_size / info.compress_size) > max_ratio:
                        add(entry, findings, "HIGH", "BOMB_RATIO", f"ratio {ratio:.1f}x > {max_ratio:.1f}x")
                if info.file_size > max_bytes or total + info.file_size > max_bytes:
                    add(entry, findings, "CRITICAL", "BOMB_TOTAL_SIZE", f"exceeds {max_bytes} bytes")
                elif not spoofed:
                    try:
                        with zf.open(info) as fh:
                            n, _ = stream_read(fh, entry, findings, total, max_bytes, info.file_size, info.CRC)
                            total += n
                    except zipfile.BadZipFile as exc:
                        if "CRC-32" not in str(exc): raise
                        add(entry, findings, "HIGH", "CRC_MISMATCH", "CRC-32 mismatch")
    if spans:
        spans.sort(key=lambda x: (x[0], x[1]))
        prev_end, prev_name = spans[0][1], spans[0][2]["name"]
        for start, end, cur in spans[1:]:
            if prev_end > start: add(cur, findings, "CRITICAL", "ZIP_OVERLAP", f"overlaps {prev_name!r}")
            if end > prev_end: prev_end, prev_name = end, cur["name"]
    return entries, findings


def inspect_tar(path: str, max_bytes: int, max_files: int) -> tuple[list[dict], list[Finding]]:
    """Stream-inspect a TAR archive using pipe mode to defeat pre-read bombs."""
    entries, findings, seen, folded, links, total = [], [], set(), {}, {}, 0
    with tarfile.open(path, "r|*") as tf:
        for count, m in enumerate(tf, 1):
            if count > max_files:
                findings.append(Finding("CRITICAL", "FILE_COUNT_BOMB", "<archive>", f"> {max_files} entries"))
                break
            kind = ("symlink" if m.issym() else "hardlink" if m.islnk()
                    else "dir" if m.isdir() else "special" if (m.isdev() or m.isfifo()) else "file")
            entries.append(entry := new_entry(m.name, kind, m.size))
            analyze_path(entry, seen, folded, findings)
            if m.size < 0: add(entry, findings, "CRITICAL", "SPOOFED_SIZE", f"negative size {m.size}"); break
            if m.issparse(): add(entry, findings, "HIGH", "SPARSE_BOMB", "sparse tar member")
            if kind == "special": add(entry, findings, "CRITICAL", "SPECIAL_FILE", "device or FIFO entry")
            if m.mode & 0o6000: add(entry, findings, "HIGH", "SETUID_BIT", f"mode {oct(m.mode)}")
            if kind in ("symlink", "hardlink"):
                handle_link(entry, m.linkname, links, findings, hard=m.islnk())
                continue
            check_chain(entry, links, findings)
            if m.size > max_bytes or total + m.size > max_bytes:
                code = "STREAM_BOMB" if m.size > max_bytes else "BOMB_TOTAL_SIZE"
                add(entry, findings, "CRITICAL", code, f"exceeds {max_bytes} bytes")
                break
            if kind == "file" and not m.issparse() and (fh := tf.extractfile(m)) is not None:
                actual, halted = stream_read(fh, entry, findings, total, max_bytes)
                if halted: break
                if actual < m.size: raise EOFError(f"truncated tar member: {m.name}")
                total += actual
    return entries, findings


def put_entry(root_real: str, norm: str, is_dir: bool, fh, total: int, max_bytes: int) -> int:
    """Safely materialize one regular file or directory within the staging root."""
    dest = os.path.realpath(os.path.join(root_real, norm))
    if dest != root_real and not dest.startswith(root_real + os.sep):
        raise ValueError(f"path escapes staging root: {norm}")
    if is_dir:
        os.makedirs(dest, exist_ok=True)
        return total
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as out:
        while buf := fh.read(CHUNK):
            if (total := total + len(buf)) > max_bytes: raise ValueError(f"exceeded {max_bytes} bytes")
            out.write(buf)
    os.chmod(dest, 0o644)
    return total


def safe_extract(path: str, fmt: str, target_dir: str, max_bytes: int) -> None:
    """Extract only regular files and directories via an isolated staging directory."""
    staging = tempfile.mkdtemp(prefix=".pandora_")
    root_real, total = os.path.realpath(staging), 0
    try:
        if fmt == "zip":
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    norm = norm_path(info.filename)
                    if not norm or (info.flag_bits & 0x1) or stat.S_ISLNK(info.external_attr >> 16): continue
                    if info.is_dir(): total = put_entry(root_real, norm, True, None, total, max_bytes)
                    else:
                        with zf.open(info) as fh: total = put_entry(root_real, norm, False, fh, total, max_bytes)
        else:
            with tarfile.open(path, "r|*") as tf:
                for m in tf:
                    norm = norm_path(m.name)
                    if not norm or not (m.isfile() or m.isdir()): continue
                    fh = None if m.isdir() else tf.extractfile(m)
                    if m.isdir() or fh is not None: total = put_entry(root_real, norm, m.isdir(), fh, total, max_bytes)
        for cur, _, files in os.walk(staging):
            rel = os.path.relpath(cur, staging)
            os.makedirs(out_dir := target_dir if rel == "." else os.path.join(target_dir, rel), exist_ok=True)
            for fname in files: shutil.move(os.path.join(cur, fname), os.path.join(out_dir, fname))
    finally:
        shutil.rmtree(staging, ignore_errors=True)
