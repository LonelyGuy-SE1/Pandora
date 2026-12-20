#!/usr/bin/env python3
"""Pandora: pre-extraction security inspector and safe streaming extractor for ZIP/TAR."""
import argparse, io, json, lzma, os, posixpath, re, shutil
import stat, struct, sys, tarfile, tempfile, unicodedata, zipfile, zlib
from dataclasses import asdict, dataclass

CHUNK, MAX_HOPS, MAX_LINK_BYTES, RATIO_MIN = 65536, 16, 4096, 65536
DEFAULT_MAX_BYTES, DEFAULT_MAX_RATIO, DEFAULT_MAX_FILES = 104_857_600, 100.0, 10_000
SEVERITIES = ("CLEAN", "WARN", "HIGH", "CRITICAL")
BIDI = frozenset(chr(c) for r in (range(0x202A, 0x202F), range(0x2066, 0x206A), (0x200E, 0x200F)) for c in r)
INVIS, NESTED_EXTS = frozenset("\u200b\u200c\u200d\ufeff"), (".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz")
DRIVE_RE, UNC_RE = re.compile(r"^[a-zA-Z]:[\\/]"), re.compile(r"^(?:\\\\|//)[^\\/]+[\\/][^\\/]+")
COLORS = {"CRITICAL": "\033[31m", "HIGH": "\033[31m", "WARN": "\033[33m", "CLEAN": "\033[32m", "RESET": "\033[0m"}
ARCHIVE_ERRORS = (tarfile.TarError, zipfile.BadZipFile, EOFError, zlib.error, lzma.LZMAError,
                  struct.error, OSError, ValueError, RuntimeError, NotImplementedError)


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


def norm_path(raw: str) -> str:
    """Normalize slash separators and dot segments into a POSIX-style path."""
    return "" if (n := posixpath.normpath(raw.replace("\\", "/"))) == "." else n


def add(entry: dict, findings: list[Finding], sev: str, code: str, detail: str) -> None:
    """Append a finding to both the entry and archive-wide findings list."""
    f = Finding(sev, code, entry["name"], detail)
    entry["findings"].append(asdict(f)); findings.append(f)


def check_chars(text: str, entry: dict, findings: list[Finding], p: str = "") -> None:
    """Flag null bytes, bidi overrides, zero-width chars, and ASCII control chars."""
    if "\x00" in text: add(entry, findings, "CRITICAL", "NULL_BYTE", f"{p}null byte")
    if any(c in BIDI for c in text): add(entry, findings, "HIGH", "UNICODE_BIDI", f"{p}bidi override/isolate char")
    if any(c in INVIS or (c != "\x00" and (ord(c) < 32 or ord(c) == 127)) for c in text):
        add(entry, findings, "WARN", "INVISIBLE_CHAR", f"{p}invisible/control char")


def analyze_path(e: dict, seen: set[str], folded: dict[str, str], fs: list[Finding]) -> None:
    """Validate entry name for traversal, collisions, control chars, and nested archives."""
    raw, norm = e["name"], e["norm"]
    check_chars(raw, e, fs)
    if is_abs_path(raw): add(e, fs, "CRITICAL", "ABS_PATH", f"absolute path {raw!r}")
    elif norm == ".." or norm.startswith("../"): add(e, fs, "CRITICAL", "ZIP_SLIP", f"escapes root: {norm!r}")
    if norm and norm in seen: add(e, fs, "HIGH", "DUPLICATE_ENTRY", f"duplicate {norm!r}")
    elif norm:
        seen.add(norm)
        key = unicodedata.normalize("NFC", norm).casefold()
        if folded.setdefault(key, norm) != norm: add(e, fs, "WARN", "CASE_COLLISION", f"collides with {folded[key]!r}")
    if e["kind"] != "dir" and norm.lower().endswith(NESTED_EXTS): add(e, fs, "WARN", "NESTED_ARCHIVE", "nested")


def resolve_links(path: str, links: dict[str, str]) -> tuple[str, str | None]:
    """Resolve path segments through recorded symlinks up to MAX_HOPS."""
    resolved, rem, hops = [], path.split("/") if path else [], 0
    while rem:
        if not (seg := rem.pop(0)) or seg == ".": continue
        if seg == "..":
            if not resolved: return posixpath.normpath(posixpath.join("..", *rem)), "escape"
            resolved.pop()
        elif (cand := "/".join(resolved + [seg])) in links:
            if (hops := hops + 1) > MAX_HOPS: return cand, "loop"
            tgt = links[cand].replace("\\", "/")
            if is_abs_path(tgt): return posixpath.normpath(posixpath.join(tgt, *rem)), "escape"
            rem = tgt.split("/") + rem
        else: resolved.append(seg)
    return "/".join(resolved), None


def flag_link(e: dict, fs: list[Finding], res: str, status: str, code: str) -> None:
    """Record a symlink loop or escape finding with its resolved landing path."""
    e["resolved"] = res; lp = status == "loop"
    add(e, fs, "CRITICAL", "SYMLINK_LOOP" if lp else code, f"{'loop at' if lp else 'escapes to'} {res!r}")


def handle_link(e: dict, tgt: str, links: dict[str, str], fs: list[Finding], hard: bool = False) -> None:
    """Validate symlink or hardlink target and record symlinks for chain analysis."""
    check_chars(tgt, e, fs, "target: "); norm = e["norm"]
    if not hard and norm: links[norm] = tgt
    if is_abs_path(tgt): return flag_link(e, fs, tgt, "escape", "SYMLINK_ESCAPE")
    base = "" if hard else posixpath.dirname(norm)
    j = norm_path(posixpath.join(base, tgt.replace("\\", "/")) if base else tgt)
    if j == ".." or j.startswith("../"): return flag_link(e, fs, j, "escape", "SYMLINK_ESCAPE")
    if (st := resolve_links(j, links))[1]: flag_link(e, fs, st[0], st[1], "SYMLINK_ESCAPE")


def check_chain(entry: dict, links: dict[str, str], findings: list[Finding]) -> None:
    """Resolve a non-symlink entry through known symlinks to catch chain escapes."""
    n, r = entry["norm"], entry["name"]
    if not links or entry["kind"] == "symlink" or is_abs_path(r) or n == ".." or n.startswith("../"): return
    if (rs := resolve_links(n, links))[1]: flag_link(entry, findings, rs[0], rs[1], "SYMLINK_CHAIN_ESCAPE")


def detect_format(path: str) -> str:
    """Identify archive format from magic bytes or ZIP EOCD signature."""
    if not os.path.isfile(path): raise OSError(f"not a regular file: {path}")
    with open(path, "rb") as fh: head = fh.read(8)
    for magic, fmt in ((b"\x1f\x8b", "tar.gz"), (b"BZh", "tar.bz2"), (b"\xfd7zXZ\x00", "tar.xz")):
        if head.startswith(magic): return fmt
    return "zip" if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08") or zipfile.is_zipfile(path) else "tar"


def check_zip_header(raw_fh, info: zipfile.ZipInfo, e: dict, fs: list[Finding]) -> tuple[int, int, int, bool]:
    """Verify LFH and Data Descriptor match Central Directory; return (start, end, data_off, ok)."""
    raw_fh.seek(info.header_offset); hdr = raw_fh.read(30)
    if len(hdr) < 30: raise zipfile.BadZipFile("truncated local header")
    sig, _, flags, method, crc, csize, usize, nlen, elen = struct.unpack("<4s3H4x3I2H", hdr)
    if sig != b"PK\x03\x04": raise zipfile.BadZipFile("invalid local header signature")
    if len(lraw := raw_fh.read(nlen)) < nlen: raise zipfile.BadZipFile("truncated local filename")
    lname = lraw.decode("utf-8" if info.flag_bits & 0x800 else "cp437", "replace")
    if not (ok := lname == info.filename and method == info.compress_type):
        add(e, fs, "CRITICAL", "LFH_MISMATCH", f"LFH name={lname!r} method={method}")
        if lname != info.filename: check_chars(lname, e, fs, "LFH: ")
    off, cd = info.header_offset + 30 + nlen + elen, (info.CRC, info.compress_size, info.file_size)
    if flags & 0x8:
        raw_fh.seek(off + info.compress_size); dd = raw_fh.read(16)
        dd = dd[4:] if dd.startswith(b"PK\x07\x08") else dd
        if len(dd) < 12 or struct.unpack("<3I", dd[:12]) != cd: add(e, fs, "CRITICAL", "DD_SIZE_MISMATCH", "DD != CD")
    elif (crc, csize, usize) != cd: add(e, fs, "CRITICAL", "LFH_SIZE_MISMATCH", "LFH crc/sizes mismatch CD")
    return info.header_offset, off + info.compress_size, off, ok


def raw_zip_read(raw_fh, off: int, info, e: dict, fs: list[Finding], total: int, lim: int) -> int:
    """Stream raw STORED/DEFLATED bytes so spoofed CD file_size cannot truncate bomb checks."""
    raw_fh.seek(off)
    left, actual, crc, dec = info.compress_size, 0, 0, zlib.decompressobj(-15) if info.compress_type == 8 else None
    while True:
        tail = (dec.unconsumed_tail if dec else b"") or (raw_fh.read(min(CHUNK, left)) if left > 0 else b"")
        if not (dec and dec.unconsumed_tail): left -= len(tail)
        out = (dec.decompress(tail, CHUNK) if tail else dec.flush()) if dec else tail
        actual += len(out); crc = zlib.crc32(out, crc)
        if total + actual > lim: add(e, fs, "CRITICAL", "BOMB_TOTAL_SIZE", f">{lim}B"); return actual
        if actual > info.file_size: add(e, fs, "CRITICAL", "SPOOFED_SIZE", f"actual>{info.file_size}"); return actual
        if not tail: break
    if (crc & 0xFFFFFFFF) != info.CRC: add(e, fs, "HIGH", "CRC_MISMATCH", "bad CRC-32")
    return actual


def stream_read(fh, e: dict, fs: list[Finding], total: int, lim: int, crc_exp=None) -> tuple[int, bool]:
    """Stream an archive member in bounded chunks to enforce byte limits and CRC-32."""
    actual, crc = 0, 0
    while buf := fh.read(CHUNK):
        actual += len(buf)
        if total + actual > lim: add(e, fs, "CRITICAL", "BOMB_TOTAL_SIZE", f">{lim}B"); return actual, True
        if crc_exp is not None: crc = zlib.crc32(buf, crc)
    if crc_exp is not None and (crc & 0xFFFFFFFF) != crc_exp: add(e, fs, "HIGH", "CRC_MISMATCH", "bad CRC-32")
    return actual, False


def read_zip_member(zf, raw_fh, off, info, e, fs, links, total, lim, max_ratio, is_link, ok) -> int:
    """Validate and stream one non-directory, unencrypted ZIP member."""
    cs, sz = info.compress_size, info.file_size
    try:
        if is_link:
            if ok:
                with zf.open(info) as fh: handle_link(e, fh.read(MAX_LINK_BYTES).decode("utf-8", "replace"), links, fs)
            return total
        spoofed = (cs == 0 and sz > 0) or (info.compress_type == 0 and cs != sz)
        if spoofed: add(e, fs, "CRITICAL", "SPOOFED_SIZE", "header size mismatch")
        if sz >= RATIO_MIN and cs > 0 and sz / cs > max_ratio:
            add(e, fs, "HIGH", "BOMB_RATIO", f"{sz / cs:.1f}x > {max_ratio:.1f}x")
        if sz > lim or total + sz > lim: add(e, fs, "CRITICAL", "BOMB_TOTAL_SIZE", f">{lim}B")
        elif not spoofed and ok:
            if info.compress_type in (0, 8): return total + raw_zip_read(raw_fh, off, info, e, fs, total, lim)
            with zf.open(info) as fh: return total + stream_read(fh, e, fs, total, lim, info.CRC)[0]
    except zipfile.BadZipFile as exc:
        if "CRC-32" not in str(exc): raise
        add(e, fs, "HIGH", "CRC_MISMATCH", "bad CRC-32")
    return total


def inspect_zip(path: str, max_bytes: int, max_ratio: float, max_files: int) -> tuple[list[dict], list[Finding]]:
    """Inspect a ZIP archive for header spoofing, overlaps, bombs, and path attacks."""
    entries, fs, seen, folded, links, spans, total = [], [], set(), {}, {}, [], 0
    with zipfile.ZipFile(path, "r") as zf, open(path, "rb") as raw_fh:
        if len(infos := zf.infolist()) > max_files:
            fs.append(Finding("CRITICAL", "FILE_COUNT_BOMB", "<archive>", f">{max_files}"))
            infos = infos[:max_files]
        for info in infos:
            lk = stat.S_ISLNK(info.external_attr >> 16)
            kind = "symlink" if lk else "dir" if info.filename.endswith("/") else "file"
            e = dict(name=info.filename, norm=norm_path(info.filename), kind=kind, size=info.file_size,
                     resolved=None, findings=[])
            entries.append(e)
            analyze_path(e, seen, folded, fs)
            s, end, off, ok = check_zip_header(raw_fh, info, e, fs)
            spans.append((s, end, e))
            check_chain(e, links, fs)
            if info.flag_bits & 0x1: add(e, fs, "WARN", "ENCRYPTED", "encrypted entry skipped")
            elif kind != "dir":
                total = read_zip_member(zf, raw_fh, off, info, e, fs, links, total, max_bytes, max_ratio, lk, ok)
        if spans:
            spans.sort(key=lambda x: (x[0], x[1]))
            pe, pn = spans[0][1], spans[0][2]["name"]
            if spans[0][0] > 0: fs.append(Finding("WARN", "POLYGLOT_PREFIX", "<archive>", f"{spans[0][0]}B"))
            for s, end, cur in spans[1:]:
                if pe > s: add(cur, fs, "CRITICAL", "ZIP_OVERLAP", f"overlaps {pn!r}")
                if end > pe: pe, pn = end, cur["name"]
        raw_fh.seek(0); pos = eocd = 0; tail = b""
        while blk := raw_fh.read(CHUNK):
            buf, i = tail + blk, -4
            while (i := buf.find(b"PK\x05\x06", i + 4)) != -1:
                eocd += not any(s <= pos - len(tail) + i < end for s, end, _ in spans)
            pos += len(blk); tail = buf[-3:]
        if eocd > 1: fs.append(Finding("CRITICAL", "MULTI_ZIP_EOCD", "<archive>", f"{eocd} EOCDs"))
    return entries, fs


def inspect_tar(path: str, max_bytes: int, max_files: int) -> tuple[list[dict], list[Finding]]:
    """Stream-inspect a TAR archive using pipe mode to defeat pre-read bombs."""
    entries, findings, seen, folded, links, total = [], [], set(), {}, {}, 0
    kinds = {b"2": "symlink", b"1": "hardlink", b"5": "dir"}
    with tarfile.open(path, "r|*") as tf:
        for count, m in enumerate(tf, 1):
            if count > max_files:
                findings.append(Finding("CRITICAL", "FILE_COUNT_BOMB", "<archive>", f">{max_files}")); break
            kind = "special" if m.isdev() or m.isfifo() else kinds.get(m.type, "file")
            entry = dict(name=m.name, norm=norm_path(m.name), kind=kind, size=m.size, resolved=None, findings=[])
            entries.append(entry); analyze_path(entry, seen, folded, findings)
            if m.size < 0: add(entry, findings, "CRITICAL", "SPOOFED_SIZE", f"negative size {m.size}"); break
            if m.issparse(): add(entry, findings, "HIGH", "SPARSE_BOMB", "sparse tar member")
            if kind == "special": add(entry, findings, "CRITICAL", "SPECIAL_FILE", "device or FIFO entry")
            if m.mode & 0o6000: add(entry, findings, "HIGH", "SETUID_BIT", f"mode {oct(m.mode)}")
            if kind in ("symlink", "hardlink"):
                if m.islnk() and norm_path(m.linkname) in links:
                    add(entry, findings, "CRITICAL", "HARDLINK_TO_SYMLINK", f"targets symlink {m.linkname!r}")
                handle_link(entry, m.linkname, links, findings, hard=m.islnk()); continue
            check_chain(entry, links, findings)
            if m.size > max_bytes or total + m.size > max_bytes:
                add(entry, findings, "CRITICAL", "STREAM_BOMB" if m.size > max_bytes else "BOMB_TOTAL_SIZE",
                    f">{max_bytes}B"); break
            if kind == "file" and not m.issparse() and (fh := tf.extractfile(m)) is not None:
                actual, halted = stream_read(fh, entry, findings, total, max_bytes)
                if halted: break
                if actual < m.size: raise EOFError(f"truncated tar member: {m.name}")
                total += actual
    return entries, findings


def put_entry(root_real: str, norm: str, is_dir: bool, fh, total: int, max_bytes: int) -> int:
    """Safely materialize one regular file or directory within the staging root."""
    dest = os.path.realpath(os.path.join(root_real, norm))
    if dest != root_real and not dest.startswith(root_real + os.sep): raise ValueError(f"escapes staging: {norm}")
    if is_dir: os.makedirs(dest, exist_ok=True); return total
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as out:
        while buf := fh.read(CHUNK):
            if (total := total + len(buf)) > max_bytes: raise ValueError(f"exceeded {max_bytes} bytes")
            out.write(buf)
    os.chmod(dest, 0o644); return total


def safe_extract(path: str, fmt: str, target_dir: str, max_bytes: int) -> None:
    """Extract only regular files and directories via an isolated staging directory."""
    staging = tempfile.mkdtemp(prefix=".pandora_"); root, total = os.path.realpath(staging), 0
    try:
        if fmt == "zip":
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    n = norm_path(info.filename)
                    if not n or (info.flag_bits & 0x1) or stat.S_ISLNK(info.external_attr >> 16): continue
                    is_dir = info.filename.endswith("/")
                    with (io.BytesIO() if is_dir else zf.open(info)) as fh:
                        total = put_entry(root, n, is_dir, fh, total, max_bytes)
        else:
            with tarfile.open(path, "r|*") as tf:
                for m in tf:
                    n = norm_path(m.name)
                    if n and (m.isdir() or (m.isfile() and (fh := tf.extractfile(m)) is not None)):
                        total = put_entry(root, n, m.isdir(), None if m.isdir() else fh, total, max_bytes)
        for cur, _, files in os.walk(staging):
            out = os.path.join(target_dir, os.path.relpath(cur, staging)); os.makedirs(out, exist_ok=True)
            for fn in files: shutil.move(os.path.join(cur, fn), os.path.join(out, fn))
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def inspect_archive(path: str, max_bytes: int = DEFAULT_MAX_BYTES,
                    max_ratio: float = DEFAULT_MAX_RATIO, max_files: int = DEFAULT_MAX_FILES) -> dict:
    """Inspect an archive and return a structured report with summary and exit code."""
    fmt = "unknown"
    try:
        fmt = detect_format(path)
        entries, findings = (inspect_zip(path, max_bytes, max_ratio, max_files) if fmt == "zip"
                             else inspect_tar(path, max_bytes, max_files))
    except ARCHIVE_ERRORS as exc:
        err = asdict(Finding("ERROR", "ARCHIVE_ERROR", path, str(exc)))
        return {"archive": path, "format": fmt, "entries": [], "findings": [err], "exit_code": 3,
                "summary": {"total_entries": 0, "critical": 0, "high": 0, "warn": 0, "max_severity": "ERROR"}}
    c = {s.lower(): sum(1 for f in findings if f.severity == s) for s in SEVERITIES[1:]}
    top = SEVERITIES[max((SEVERITIES.index(f.severity) for f in findings), default=0)]
    return {"archive": path, "format": fmt, "entries": entries, "findings": [asdict(f) for f in findings],
            "summary": {"total_entries": len(entries), **c, "max_severity": top},
            "exit_code": 2 if (c["critical"] or c["high"]) else (1 if c["warn"] else 0)}


def render_report(report: dict, no_color: bool = False) -> str:
    """Render an archive report as an optional ANSI color-coded landing-path tree."""
    color = not no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    paint = lambda s, t=None: f"{COLORS.get(s, '')}{t or '[' + s + ']'}{COLORS['RESET']}" if color else (t or f"[{s}]")
    s, entries = report["summary"], report["entries"]
    lines = [f"{report['archive']} ({report['format']}, {s['total_entries']} entries)"]
    for i, e in enumerate(entries):
        last, pad = i == len(entries) - 1, "    " if i == len(entries) - 1 else "│   "
        sev = SEVERITIES[max((SEVERITIES.index(f["severity"]) for f in e["findings"]), default=0)]
        lbl = f"{e['name']} ──► {e['resolved']}" if e["resolved"] else e["name"]
        lines.append(f"{'└── ' if last else '├── '}{paint(sev, lbl)}")
        lines += [f"{pad}{paint(f['severity'])} {f['code']}: {f['detail']}" for f in e["findings"]]
    lines += [f"{paint(f['severity'])} {f['code']}: {f['detail']}"
              for f in report["findings"] if f["entry"] in ("<archive>", report["archive"])]
    return "\n".join(lines + [f"Summary: {s['critical']}C {s['high']}H {s['warn']}W (exit {report['exit_code']})"])


def run_demo(no_color: bool = False) -> int:
    """Build compound malicious ZIP and TAR demos in a temp dir and inspect both."""
    with tempfile.TemporaryDirectory() as tmp:
        zpath, tpath = os.path.join(tmp, "demo_evil.zip"), os.path.join(tmp, "demo_evil.tar")
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            for n, b in (("safe/readme.txt", "ok"), ("../../etc/cron.d/pwn", "id"), ("report\u202etxt.py", "1"),
                         ("bomb.txt", b"\x00" * 200_000), ("innocent.txt", "p")): zf.writestr(n, b)
            for n, t in (("a", "b"), ("b", "/etc")):
                zi = zipfile.ZipInfo(n); zi.create_system, zi.external_attr = 3, 0o120777 << 16; zf.writestr(zi, t)
            zf.writestr("a/passwd", "x"); off = zf.getinfo("innocent.txt").header_offset + 30
        with open(zpath, "rb") as fh: raw = bytearray(fh.read()); raw[off:off + 12] = b"evil_pay.txt"
        with open(zpath, "wb") as fh: fh.write(raw)
        with tarfile.open(tpath, "w") as tf:
            for n, k, d, mo, ln in (("notes.txt", b"0", b"ok", 0o644, ""), ("suid_bin", b"0", b"e", 0o4755, ""),
                                    ("link_etc", b"1", b"", 0o644, "/etc/shadow"), ("pipe", b"6", b"", 0o644, "")):
                ti = tarfile.TarInfo(n); ti.type, ti.mode, ti.size, ti.linkname = k, mo, len(d), ln
                tf.addfile(ti, io.BytesIO(d) if d else None)
        print("\n\n".join(render_report(inspect_archive(p), no_color) for p in (zpath, tpath)))
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for inspection, JSON reporting, safe extraction, and demo."""
    ap = argparse.ArgumentParser(prog="pandora", description="Inspect ZIP/TAR archives before extraction.")
    ap.add_argument("archive", nargs="?")
    ap.add_argument("--extract", metavar="DIR")
    for fl in ("--json", "--demo", "--no-color"): ap.add_argument(fl, action="store_true")
    for fl, t, d in (("--max-bytes", int, DEFAULT_MAX_BYTES), ("--max-ratio", float, DEFAULT_MAX_RATIO),
                     ("--max-files", int, DEFAULT_MAX_FILES)): ap.add_argument(fl, type=t, default=d)
    args = ap.parse_args(argv)
    if args.demo: return run_demo(args.no_color)
    if not args.archive:
        ap.print_usage(sys.stderr)
        return 3
    report = inspect_archive(args.archive, args.max_bytes, args.max_ratio, args.max_files)
    if args.extract and report["exit_code"] < 2:
        try: safe_extract(args.archive, report["format"], args.extract, args.max_bytes)
        except ARCHIVE_ERRORS as exc:
            report["findings"].append(asdict(Finding("ERROR", "EXTRACT_ERROR", args.archive, str(exc))))
            report["exit_code"] = 3
    print(json.dumps(report, indent=2) if args.json else render_report(report, args.no_color))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
