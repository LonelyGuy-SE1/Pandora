# Pandora

![Pandora inspection flow: sealed, inspect, refuse or extract](assets/pandora_flow.png)

Pre-extraction security inspector and safe streaming extractor for ZIP and TAR archives.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies: stdlib only](https://img.shields.io/badge/dependencies-stdlib%20only-2EA043?style=flat-square)
![Sprint: 299/300 lines](https://img.shields.io/badge/sprint-299%2F300%20lines-0969DA?style=flat-square)
![Tests: 77 passing](https://img.shields.io/badge/tests-77%20passing-2EA043?style=flat-square)
![Formats: ZIP and TAR](https://img.shields.io/badge/formats-ZIP%20%7C%20TAR-57606A?style=flat-square)

**Discipline:** Sprint (Code Olympics Winter Championship 2026)

## Quick Start

```bash
# Inspect an archive (color-coded landing-path tree + summary)
python3 pandora.py <archive>

# Emit structured JSON report
python3 pandora.py <archive> --json

# Safe-extract only when zero CRITICAL and zero HIGH findings exist
python3 pandora.py <archive> --extract <dir>

# Run live demo on compound malicious ZIP and TAR archives (built in a temp dir)
python3 pandora.py --demo

# Run the test suite (77 unit, adversarial, CVE PoC, fuzz, differential, and Sprint gate tests)
python3 -m unittest discover -s tests -v
```

## Demo

Video walkthrough: [assets/pandora_demo.mp4](assets/pandora_demo.mp4)

### Compound archive autopsy (`--demo`)

![pandora --demo](assets/cmd_demo.png)

### Refusing a malicious archive (`--extract`, exit 2)

![pandora --extract refused](assets/cmd_extract_refuse.png)

### Safely extracting a clean archive (`--extract`, exit 0)

![pandora --extract clean](assets/cmd_extract_clean.png)

### Structured JSON report (`--json`)

![pandora --json](assets/cmd_json.png)

### Line count and test suite

![sprint_count and unittest](assets/cmd_tests.png)

### Options

| Flag | Default | Purpose |
|---|---|---|
| `--json` | off | Print JSON report (`archive`, `format`, `entries`, `findings`, `summary`, `exit_code`) |
| `--extract DIR` | off | Extract regular files and directories via staging if `exit_code < 2` |
| `--demo` | off | Build and inspect compound malicious ZIP and TAR demo archives |
| `--max-bytes` | `104857600` | Maximum cumulative decompressed size (100 MiB) |
| `--max-ratio` | `100.0` | Compression ratio threshold for entries >= 64 KiB |
| `--max-files` | `10000` | Maximum archive entry count |
| `--no-color` | off | Disable ANSI colors (also auto-disabled on non-TTY or `NO_COLOR`) |

### Exit Codes

| Code | Meaning |
|---|---|
| ![0](https://img.shields.io/badge/0-CLEAN-2EA043?style=flat-square) | Clean (no findings) |
| ![1](https://img.shields.io/badge/1-WARN-CA8A04?style=flat-square) | `WARN` findings only |
| ![2](https://img.shields.io/badge/2-BLOCKED-CF222E?style=flat-square) | `CRITICAL` or `HIGH` findings detected (extraction refused, target dir untouched) |
| ![3](https://img.shields.io/badge/3-ERROR-57606A?style=flat-square) | Missing, unsupported, unreadable, or corrupt/truncated archive |

## Threat Matrix

### Covered

| Code | Severity | Detection |
|---|---|---|
| `NULL_BYTE` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | `\x00` when exposed in raw ZIP Local File Headers, link targets, or TAR PAX headers (stdlib truncates C-string/CD names at `\x00`) |
| `ABS_PATH` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Leading `/` or `\`, Windows drive letters (`C:\`, `C:/`), or UNC paths |
| `ZIP_SLIP` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | `..` traversal escaping extraction root after `/` and `\` normalization |
| `SYMLINK_ESCAPE` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Symlink or hardlink target pointing outside root or to an absolute path |
| `SYMLINK_CHAIN_ESCAPE` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Entry traversing an N-step symlink chain resolving outside root |
| `SYMLINK_LOOP` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Self-loop, mutual cycle, or symlink resolution exceeding 16 hops |
| `LFH_MISMATCH` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | ZIP Local File Header filename or compression method differs from Central Directory (CVE-2026-115905; Zombie ZIP technique, CVE-2026-0866 rejected as obfuscation) |
| `LFH_SIZE_MISMATCH` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | ZIP LFH CRC-32, compressed size, or uncompressed size differs from CD when bit 3 is unset and not a `0xFFFFFFFF` ZIP64 sentinel (CVE-2026-0866 rejected as obfuscation) |
| `DD_SIZE_MISMATCH` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | ZIP Data Descriptor (`PK\x07\x08` optional + CRC/sizes) differs from CD when bit 3 is set (GHSA-vjvj-3m3f-fgmm) |
| `MULTI_ZIP_EOCD` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | More than one End-of-Central-Directory (`PK\x05\x06`) signature outside entry payloads (concatenated multi-ZIP bypasses) |
| `HARDLINK_TO_SYMLINK` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | TAR hardlink targeting a previously seen symlink (CVE-2026-11940 depth-shift bypass) |
| `ZIP_OVERLAP` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Overlapping compressed spans across ZIP entries (non-recursive zip bombs) |
| `FILE_COUNT_BOMB` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Archive entry count exceeds `--max-files` |
| `BOMB_TOTAL_SIZE` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Declared or streamed size exceeds `--max-bytes` |
| `STREAM_BOMB` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Single TAR member size exceeds `--max-bytes` (aborted before reading payload) |
| `SPOOFED_SIZE` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | Zero compressed size with nonzero output, STORED size mismatch, actual bytes > declared, or negative TAR size |
| `SPECIAL_FILE` | ![CRITICAL](https://img.shields.io/badge/CRITICAL-CF222E?style=flat-square) | TAR device node or FIFO |
| `UNICODE_BIDI` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | Bidi override/isolate characters (`U+202A` to `U+202E`, `U+2066` to `U+2069`, `U+200E` to `U+200F`) |
| `CONTROL_CHAR` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | ASCII control characters (`0x01` to `0x1f`, `0x7f`) in names, link targets, or mismatched LFH names |
| `DUPLICATE_ENTRY` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | Identical normalized path appearing more than once |
| `PATH_CONFLICT` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | Regular file colliding with a directory or parent path prefix (`a` vs `a/b` or `a/`) |
| `BOMB_RATIO` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | Entry >= 64 KiB whose expansion ratio exceeds `--max-ratio` |
| `CRC_MISMATCH` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | Computed CRC-32 differs from ZIP header CRC-32 |
| `SPARSE_BOMB` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | GNU sparse TAR member |
| `SETUID_BIT` | ![HIGH](https://img.shields.io/badge/HIGH-D97706?style=flat-square) | TAR member with setuid (`0o4000`) or setgid (`0o2000`) mode bits |
| `INVISIBLE_CHAR` | ![WARN](https://img.shields.io/badge/WARN-CA8A04?style=flat-square) | Zero-width chars (`U+200B` to `U+200D`, `U+FEFF`) |
| `CASE_COLLISION` | ![WARN](https://img.shields.io/badge/WARN-CA8A04?style=flat-square) | Distinct paths colliding under `unicodedata.normalize("NFC", path).casefold()` (cross-platform warning; does not block extraction) |
| `NESTED_ARCHIVE` | ![WARN](https://img.shields.io/badge/WARN-CA8A04?style=flat-square) | Non-directory entry ending in `.zip`, `.tar`, `.tgz`, `.gz`, `.bz2`, or `.xz` |
| `ENCRYPTED` | ![WARN](https://img.shields.io/badge/WARN-CA8A04?style=flat-square) | Encrypted ZIP entry (`flag_bits & 0x1`); skipped during inspection and extraction |
| `POLYGLOT_PREFIX` | ![WARN](https://img.shields.io/badge/WARN-CA8A04?style=flat-square) | Prepended bytes before the first ZIP Local File Header (`min(header_offset) > 0`) |

### Explicitly Not Covered

- No `.7z`, `.rar`, or non-ZIP/TAR formats.
- No password-protected archive decryption (encrypted entries are flagged `WARN` and skipped).
- No multi-level recursive unpacking (nested archives are flagged `WARN: NESTED_ARCHIVE`).
- No content-level malware/signature scanning inside extracted payloads.
- No Windows-specific path quirk handling (`C:foo` drive-relative paths, NTFS alternate data streams, reserved device names such as `CON`, or trailing dots/spaces).
- No 8-byte ZIP64 streaming Data Descriptors (bit 3 validator expects 4-byte CRC/size fields).

## Key Design Decisions

### LFH/DD reconciliation and raw DEFLATE streaming

`pandora.py` unpacks the 30-byte Local File Header (`<4s3H4x3I2H`) to catch filename, method, CRC, and size differentials (CVE-2026-115905; Zombie ZIP method spoofing, CVE-2026-0866 rejected as obfuscation). It honors `0xFFFFFFFF` ZIP64 sentinels and validates trailing bit-3 Data Descriptors (GHSA-vjvj-3m3f-fgmm).

It also scans raw chunks for `PK\x05\x06` outside entry spans (`MULTI_ZIP_EOCD`) and prepended prefixes (`POLYGLOT_PREFIX`). `STORED`/`DEFLATED` payloads stream directly through `zlib.decompressobj(-15)` so a spoofed CD `file_size` cannot truncate bomb detection.

### Pipe-mode TAR inspection (`r|*`)

TAR archives (including `.tar.gz`, `.tar.bz2`, and `.tar.xz`) are opened in sequential streaming pipe mode instead of `r:*` with `getmembers()`.

Member size limits are enforced before reading or skipping payload bytes, defeating pre-read compressed stream bombs without loading the archive into memory.

### N-step symlink dictionary

Symlinks are recorded in extraction order as `{norm_link: target}` and every entry is resolved segment-by-segment up to 16 hops.

This catches direct escapes, loops, and multi-hop chains (`a -> b`, `b -> /etc`, `a/passwd`) and prints resolved escape arrows (`a/passwd ──► /etc/passwd`).

### Staged safe extraction and terminal safety

`--extract` refuses exit code `2` without touching `<dir>` and stages only regular files and directories with `os.path.realpath` containment. Regular file modes are flattened to `0o644` (dropping execute bits), and safe internal symlinks or hardlinks are skipped during extraction with a `skipped N link(s)` notice on stderr.

Before moving staged files, all existing destination components are checked for symlinks and file/directory type conflicts so partial writes are avoided. Existing regular files at the same path inside `<dir>` are overwritten when extraction succeeds.

Rendered output escapes ASCII control chars (`0x00` to `0x1f`, `0x7f`) to block terminal ANSI injection.

---

AI coding assistance was used for CVE research, drafting and refactoring the implementation under the 300-line Sprint cap, and scaffolding adversarial test cases.
