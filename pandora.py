#!/usr/bin/env python3
"""Pandora: pre-extraction security inspector and safe streaming extractor for ZIP/TAR."""
import argparse, bz2, json, lzma, os, posixpath, re, shutil
import stat, struct, sys, tarfile, tempfile, unicodedata, zipfile, zlib
from dataclasses import asdict, dataclass

CHUNK, MAX_HOPS, MAX_LINK_BYTES, RATIO_MIN_BYTES = 65536, 16, 4096, 65536
DEFAULT_MAX_BYTES, DEFAULT_MAX_RATIO, DEFAULT_MAX_FILES = 104_857_600, 100.0, 10_000
SEVERITY_RANK = {"CLEAN": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}
BIDI_CHARS = frozenset(
    chr(c) for r in (range(0x202A, 0x202F), range(0x2066, 0x206A), (0x200E, 0x200F)) for c in r
)
INVISIBLE_CHARS = frozenset("\u200b\u200c\u200d\ufeff")
NESTED_EXTS = (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz")
DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
UNC_RE = re.compile(r"^(?:\\\\|//)[^\\/]+[\\/][^\\/]+")
COLORS = {"CRITICAL": "\033[31m", "HIGH": "\033[31m", "WARN": "\033[33m", "CLEAN": "\033[32m", "RESET": "\033[0m"}
ARCHIVE_ERRORS = (
    tarfile.TarError, zipfile.BadZipFile, EOFError, zlib.error,
    lzma.LZMAError, bz2.BZ2Error, struct.error, OSError, ValueError, NotImplementedError,
)


@dataclass(frozen=True)
class Finding:
    """Single security finding attached to an archive entry or the archive itself."""
    severity: str
    code: str
    entry: str
    detail: str


def is_abs_path(raw: str) -> bool:
    """Return True for POSIX root, Windows drive, or UNC paths."""
    return raw.startswith(("/", "\\")) or bool(DRIVE_RE.match(raw) or UNC_RE.match(raw))


def normalize_entry(raw: str) -> str:
    """Normalize slash separators and dot segments into a POSIX-style path."""
    norm = posixpath.normpath(raw.replace("\\", "/"))
    return "" if norm == "." else norm


def record(entry: dict, findings: list[Finding], severity: str, code: str, detail: str) -> None:
    """Append a finding to both the entry and archive-wide findings list."""
    item = Finding(severity, code, entry["name"], detail)
    entry["findings"].append(asdict(item))
    findings.append(item)


def check_text_chars(text: str, entry: dict, findings: list[Finding], label: str = "") -> None:
    """Flag null bytes, bidi overrides, zero-width chars, and ASCII control chars."""
    prefix = f"{label}: " if label else ""
    if "\x00" in text:
        record(entry, findings, "CRITICAL", "NULL_BYTE", f"{prefix}null byte detected")
    if any(ch in BIDI_CHARS for ch in text):
        record(entry, findings, "HIGH", "UNICODE_BIDI", f"{prefix}bidi override/isolate char")
    if any(ch in INVISIBLE_CHARS or (ch != "\x00" and (ord(ch) < 32 or ord(ch) == 127)) for ch in text):
        record(entry, findings, "WARN", "INVISIBLE_CHAR", f"{prefix}invisible or control char")


def analyze_path(entry: dict, seen: set[str], folded: dict[str, str], findings: list[Finding]) -> str:
    """Validate entry name for traversal, collisions, control chars, and nested archives."""
    raw, norm = entry["name"], entry["norm"]
    check_text_chars(raw, entry, findings)
    if is_abs_path(raw):
        record(entry, findings, "CRITICAL", "ABS_PATH", f"absolute path: {raw!r}")
    elif norm == ".." or norm.startswith("../"):
        record(entry, findings, "CRITICAL", "ZIP_SLIP", f"traversal escapes root: {norm!r}")
    if norm and norm in seen:
        record(entry, findings, "HIGH", "DUPLICATE_ENTRY", f"duplicate normalized path: {norm!r}")
    elif norm:
        seen.add(norm)
        key = unicodedata.normalize("NFC", norm).casefold()
        if key in folded and folded[key] != norm:
            record(entry, findings, "WARN", "CASE_COLLISION", f"collides with {folded[key]!r}")
        folded.setdefault(key, norm)
    if entry["kind"] != "dir" and norm.lower().endswith(NESTED_EXTS):
        record(entry, findings, "WARN", "NESTED_ARCHIVE", "nested archive entry")
    return norm


def resolve_links(norm_path: str, links: dict[str, str]) -> tuple[str, str | None]:
    """Resolve path segments through recorded symlinks up to MAX_HOPS."""
    if not norm_path:
        return "", None
    resolved: list[str] = []
    remaining = norm_path.split("/")
    hops = 0
    while remaining:
        seg = remaining.pop(0)
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not resolved:
                return posixpath.normpath(posixpath.join("..", *remaining)), "escape"
            resolved.pop()
            continue
        candidate = "/".join(resolved + [seg])
        if candidate in links:
            hops += 1
            if hops > MAX_HOPS:
                return candidate, "loop"
            target = links[candidate].replace("\\", "/")
            if is_abs_path(target):
                return posixpath.normpath(posixpath.join(target, *remaining)), "escape"
            remaining = target.split("/") + remaining
            continue
        resolved.append(seg)
    return "/".join(resolved), None


def handle_link(
    entry: dict, target: str, links: dict[str, str], findings: list[Finding], is_hard: bool = False
) -> None:
    """Validate symlink or hardlink target and record symlinks for chain analysis."""
    check_text_chars(target, entry, findings, "link target")
    norm = entry["norm"]
    if not is_hard and norm:
        links[norm] = target
    if is_abs_path(target):
        entry["resolved"] = target
        record(entry, findings, "CRITICAL", "SYMLINK_ESCAPE", f"link escapes to {target!r}")
        return
    base = "" if is_hard else posixpath.dirname(norm)
    joined = normalize_entry(posixpath.join(base, target.replace("\\", "/")) if base else target)
    if joined == ".." or joined.startswith("../"):
        entry["resolved"] = joined
        record(entry, findings, "CRITICAL", "SYMLINK_ESCAPE", f"link escapes to {joined!r}")
        return
    resolved, status = resolve_links(joined, links)
    if status == "loop":
        entry["resolved"] = resolved
        record(entry, findings, "CRITICAL", "SYMLINK_LOOP", f"symlink loop at {resolved!r}")
    elif status == "escape":
        entry["resolved"] = resolved
        record(entry, findings, "CRITICAL", "SYMLINK_ESCAPE", f"link escapes to {resolved!r}")


def check_entry_chain(entry: dict, links: dict[str, str], findings: list[Finding]) -> None:
    """Resolve a non-symlink entry through previously seen symlinks to detect chain escapes."""
    norm = entry["norm"]
    if not links or entry["kind"] == "symlink" or is_abs_path(entry["name"]) or norm == ".." or norm.startswith("../"):
        return
    resolved, status = resolve_links(norm, links)
    if status:
        entry["resolved"] = resolved
        code = "SYMLINK_LOOP" if status == "loop" else "SYMLINK_CHAIN_ESCAPE"
        detail = f"symlink loop at {resolved!r}" if status == "loop" else f"resolves outside root to {resolved!r}"
        record(entry, findings, "CRITICAL", code, detail)
