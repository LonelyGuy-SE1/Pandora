# Pandora

Pre-extraction security inspector and safe streaming extractor for ZIP and TAR archives.

**Discipline:** Sprint (Code Olympics Winter Championship 2026)  
**Line count:** 285 / 300 counted lines (every line <= 120 characters)  
**Dependencies:** Python 3.10+ standard library only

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

# Run the test suite (62 unit, adversarial, fuzz, differential, and Sprint gate tests)
python3 -m unittest discover -s tests -v
```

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
| `0` | Clean (no findings) |
| `1` | `WARN` findings only |
| `2` | `CRITICAL` or `HIGH` findings detected (extraction refused, target dir untouched) |
| `3` | Missing, unsupported, unreadable, or corrupt/truncated archive |

## Threat Matrix

### Covered

| Code | Severity | Detection |
|---|---|---|
| `NULL_BYTE` | CRITICAL | `\x00` in entry name, link target, or raw ZIP Local File Header |
| `ABS_PATH` | CRITICAL | Leading `/` or `\`, Windows drive letters (`C:\`, `C:/`), or UNC paths |
| `ZIP_SLIP` | CRITICAL | `..` traversal escaping extraction root after `/` and `\` normalization |
| `SYMLINK_ESCAPE` | CRITICAL | Symlink or hardlink target pointing outside root or to an absolute path |
| `SYMLINK_CHAIN_ESCAPE` | CRITICAL | Entry traversing an N-step symlink chain resolving outside root |
| `SYMLINK_LOOP` | CRITICAL | Self-loop, mutual cycle, or symlink resolution exceeding 16 hops |
| `LFH_MISMATCH` | CRITICAL | ZIP Local File Header filename differs from Central Directory filename |
| `ZIP_OVERLAP` | CRITICAL | Overlapping compressed spans across ZIP entries (non-recursive zip bombs) |
| `FILE_COUNT_BOMB` | CRITICAL | Archive entry count exceeds `--max-files` |
| `BOMB_TOTAL_SIZE` | CRITICAL | Declared or streamed size exceeds `--max-bytes` |
| `STREAM_BOMB` | CRITICAL | Single TAR member size exceeds `--max-bytes` (aborted before reading payload) |
| `SPOOFED_SIZE` | CRITICAL | Zero compressed size with nonzero output, STORED size mismatch, actual bytes > declared, or negative TAR size |
| `SPECIAL_FILE` | CRITICAL | TAR device node or FIFO |
| `UNICODE_BIDI` | HIGH | Bidi override/isolate characters (`U+202A` to `U+202E`, `U+2066` to `U+2069`, `U+200E` to `U+200F`) |
| `DUPLICATE_ENTRY` | HIGH | Identical normalized path appearing more than once |
| `BOMB_RATIO` | HIGH | Entry >= 64 KiB whose expansion ratio exceeds `--max-ratio` |
| `CRC_MISMATCH` | HIGH | Computed CRC-32 differs from ZIP header CRC-32 |
| `SPARSE_BOMB` | HIGH | GNU sparse TAR member |
| `SETUID_BIT` | HIGH | TAR member with setuid (`0o4000`) or setgid (`0o2000`) mode bits |
| `INVISIBLE_CHAR` | WARN | Zero-width chars (`U+200B` to `U+200D`, `U+FEFF`) or ASCII control chars |
| `CASE_COLLISION` | WARN | Distinct paths colliding under `unicodedata.normalize("NFC", path).casefold()` |
| `NESTED_ARCHIVE` | WARN | Non-directory entry ending in `.zip`, `.tar`, `.tgz`, `.gz`, `.bz2`, or `.xz` |
| `ENCRYPTED` | WARN | Encrypted ZIP entry (`flag_bits & 0x1`); skipped during inspection and extraction |

### Explicitly Not Covered

- No `.7z`, `.rar`, or non-ZIP/TAR formats.
- No password-protected archive decryption (encrypted entries are flagged `WARN` and skipped).
- No multi-level recursive unpacking (nested archives are flagged `WARN: NESTED_ARCHIVE`).
- No content-level malware/signature scanning inside extracted payloads.

## Key Design Decisions

- **LFH vs. Central Directory check and raw DEFLATE streaming:** `pandora.py` seeks directly to each ZIP entry's `header_offset`, unpacks the 30-byte Local File Header, and compares the decoded filename against the Central Directory (`LFH_MISMATCH`). It also checks raw `\x00` and control chars in mismatched LFH names that Python's `zipfile` truncates. For `STORED` and `DEFLATED` entries, it streams raw bytes directly through `zlib.decompressobj(-15)` in 64 KiB chunks so a spoofed `file_size` in the Central Directory cannot cause `ZipExtFile` to stop reading early and hide a bomb.
- **Pipe-mode TAR inspection (`r|*`):** TAR archives (including `.tar.gz`, `.tar.bz2`, and `.tar.xz`) are opened in sequential streaming pipe mode instead of `r:*` with `getmembers()`. Member size limits are enforced before reading or skipping payload bytes, defeating pre-read compressed stream bombs without loading the archive into memory.
- **N-step symlink dictionary:** Symlinks are recorded in extraction order as `{norm_link: target}` and every entry is resolved segment-by-segment up to 16 hops. This catches direct escapes, loops, and multi-hop chains (`a -> b`, `b -> /etc`, `a/passwd`) and prints resolved escape arrows (`a/passwd ──► /etc/passwd`).
- **Staged safe extraction:** `--extract` runs full inspection first, refuses exit code `2` without creating or modifying `<dir>`, extracts only regular files and directories into a temporary staging directory with `os.path.realpath` containment checks and `0o644` permissions, and moves staged files into `<dir>` only after streaming finishes cleanly.

## AI Tool Usage

AI coding assistance was used to draft, refine, and verify the implementation, test suite, and documentation.
