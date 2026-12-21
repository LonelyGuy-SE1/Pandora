"""Comprehensive unit, adversarial, fuzz, differential, and Sprint gate tests for pandora."""
import ast
import io
import json
import os
import random
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import tokenize
import unicodedata
import unittest
import zipfile
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "pandora.py")
sys.path.insert(0, ROOT)
import pandora  # noqa: E402


def make_zip(path, entries, compression=zipfile.ZIP_DEFLATED):
    """entries: list of (name, data_or_bytes, optional_kwargs dict)."""
    with zipfile.ZipFile(path, "w", compression) as zf:
        for item in entries:
            name, data = item[0], item[1]
            kw = item[2] if len(item) > 2 else {}
            if isinstance(data, str):
                data = data.encode("utf-8")
            zi = zipfile.ZipInfo(name)
            zi.compress_type = kw.get("compress_type", compression)
            if kw.get("symlink"):
                zi.create_system = 3
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            elif name.endswith("/"):
                zi.create_system = 3
                zi.external_attr = (stat.S_IFDIR | 0o755) << 16
            else:
                zi.create_system = 3
                zi.external_attr = (stat.S_IFREG | 0o644) << 16
            if kw.get("flag_bits"):
                zi.flag_bits |= kw["flag_bits"]
            zf.writestr(zi, data)
    return path


def make_tar(path, members, mode="w"):
    """members: list of dict(name, data, type, mode, linkname, size)."""
    with tarfile.open(path, mode) as tf:
        for m in members:
            data = m.get("data", b"")
            if isinstance(data, str):
                data = data.encode("utf-8")
            ti = tarfile.TarInfo(m["name"])
            ti.type = m.get("type", tarfile.REGTYPE)
            ti.mode = m.get("mode", 0o755 if ti.type == tarfile.DIRTYPE else 0o644)
            ti.linkname = m.get("linkname", "")
            ti.size = m["size"] if "size" in m else len(data)
            tf.addfile(ti, io.BytesIO(data) if data and ti.type == tarfile.REGTYPE else None)
    return path


def make_sparse_tar(path, name="sparse.bin", real_size=1024):
    """Build a minimal GNU sparse tar header (type 'S') with 0-byte payload."""
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.GNUTYPE_SPARSE
    ti.size = 0
    raw = bytearray(ti.tobuf(tarfile.GNU_FORMAT))
    # Populate GNU sparse realsize field at offset 483 (12-byte octal)
    raw[483:495] = f"{real_size:011o}\x00".encode("ascii")
    # Recompute header checksum
    raw[148:156] = b"        "
    chk = sum(raw)
    raw[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    with open(path, "wb") as fh:
        fh.write(raw)
        fh.write(b"\x00" * 1024)
    return path


def make_encrypted_zip(path, name="secret.txt", payload=b"topsecret"):
    """Build a single-entry ZIP with general purpose encryption bit 0x1 set."""
    make_zip(path, [(name, payload)], compression=zipfile.ZIP_STORED)
    with open(path, "rb") as fh:
        raw = bytearray(fh.read())
    # Set bit 0 in LFH flag_bits (offset 6) and CD flag_bits
    raw[6] |= 0x01
    cd_off = raw.index(b"PK\x01\x02")
    raw[cd_off + 8] |= 0x01
    with open(path, "wb") as fh:
        fh.write(raw)
    return path


def patch_cd_field(path, entry_idx, offset_from_cd_sig, fmt, value):
    """Patch a field inside the Nth Central Directory header of a ZIP."""
    with open(path, "rb") as fh:
        raw = bytearray(fh.read())
    pos = -1
    for _ in range(entry_idx + 1):
        pos = raw.index(b"PK\x01\x02", pos + 1)
    struct.pack_into(fmt, raw, pos + offset_from_cd_sig, value)
    with open(path, "wb") as fh:
        fh.write(raw)
    return path


def finding_codes(report):
    return {f["code"] for f in report["findings"]}


def tree_files(root):
    out = {}
    for cur, dirs, files in os.walk(root):
        for d in dirs:
            out[os.path.relpath(os.path.join(cur, d), root) + "/"] = None
        for f in files:
            p = os.path.join(cur, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = fh.read()
    return out


class PandoraTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def p(self, name):
        return os.path.join(self.dir, name)

    def inspect(self, path, **kw):
        return pandora.inspect_archive(path, **kw)

    def run_cli(self, *args, env=None):
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        return subprocess.run(
            [sys.executable, SCRIPT, *args],
            capture_output=True, text=True, env=run_env, timeout=15,
        )

    # --- Clean archives & byte-identical extraction ---

    def test_clean_zip(self):
        zp = make_zip(self.p("clean.zip"), [
            ("docs/", b""),
            ("docs/readme.txt", "hello utf-8 café"),
            ("empty.txt", b""),
            ("a/../b/ok.txt", "stays inside"),
        ])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["format"], "zip")
        self.assertEqual(rep["findings"], [])
        out = self.p("out_zip")
        res = self.run_cli(zp, "--extract", out)
        self.assertEqual(res.returncode, 0, res.stderr)
        files = tree_files(out)
        self.assertEqual(files["docs/readme.txt"], "hello utf-8 café".encode("utf-8"))
        self.assertEqual(files["empty.txt"], b"")
        self.assertEqual(files["b/ok.txt"], b"stays inside")
        mode = stat.S_IMODE(os.stat(os.path.join(out, "docs/readme.txt")).st_mode)
        self.assertEqual(mode, 0o644)

    def test_clean_empty_zip(self):
        zp = make_zip(self.p("empty.zip"), [])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["summary"]["total_entries"], 0)

    def test_zip_empty_filename_entry(self):
        zp = make_zip(self.p("empty_name.zip"), [("", b"")], compression=zipfile.ZIP_STORED)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["entries"][0]["name"], "")
        self.assertEqual(rep["entries"][0]["kind"], "file")
        out = self.p("out_empty_name")
        res = self.run_cli(zp, "--extract", out)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_extract_blocks_preexisting_symlink_in_dest_zip_and_tar(self):
        for fmt in ("zip", "tar"):
            with self.subTest(fmt=fmt, attack="dir_symlink"):
                outside = self.p(f"outside_{fmt}_dir")
                dest = self.p(f"dest_{fmt}_dir")
                os.makedirs(outside)
                os.makedirs(dest)
                os.symlink(outside, os.path.join(dest, "sub"))
                if fmt == "zip":
                    arc = make_zip(self.p(f"symdest_{fmt}.zip"), [("first.txt", "1"), ("sub/pwn.txt", "2")])
                else:
                    arc = make_tar(self.p(f"symdest_{fmt}.tar"), [
                        {"name": "first.txt", "data": b"1"},
                        {"name": "sub/pwn.txt", "data": b"2"},
                    ])
                res = self.run_cli(arc, "--extract", dest)
                self.assertEqual(res.returncode, 3)
                self.assertFalse(os.path.exists(os.path.join(outside, "pwn.txt")))
                self.assertFalse(os.path.exists(os.path.join(dest, "first.txt")))
            with self.subTest(fmt=fmt, attack="file_symlink"):
                outside = self.p(f"outside_{fmt}_file")
                dest = self.p(f"dest_{fmt}_file")
                os.makedirs(outside)
                os.makedirs(dest)
                victim = os.path.join(outside, "victim.txt")
                with open(victim, "wb") as fh:
                    fh.write(b"orig")
                os.symlink(victim, os.path.join(dest, "target.txt"))
                if fmt == "zip":
                    arc = make_zip(self.p(f"fsym_{fmt}.zip"), [("target.txt", "overwritten")])
                else:
                    arc = make_tar(self.p(f"fsym_{fmt}.tar"), [{"name": "target.txt", "data": b"overwritten"}])
                res = self.run_cli(arc, "--extract", dest)
                self.assertEqual(res.returncode, 3)
                with open(victim, "rb") as fh:
                    self.assertEqual(fh.read(), b"orig")

    def test_valid_zip64_clean_and_extracts(self):
        zp = self.p("valid_z64.zip")
        with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            with zf.open(zipfile.ZipInfo("z64.txt"), "w", force_zip64=True) as out:
                out.write(b"hello zip64 world")
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0, rep["findings"])
        self.assertNotIn("LFH_SIZE_MISMATCH", finding_codes(rep))
        out_dir = self.p("out_z64")
        res = self.run_cli(zp, "--extract", out_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        with open(os.path.join(out_dir, "z64.txt"), "rb") as fh:
            self.assertEqual(fh.read(), b"hello zip64 world")

    def test_path_conflict_file_and_dir_clash(self):
        cases = (
            ("f_then_child", [("a", "file"), ("a/b", "nested")]),
            ("child_then_f", [("a/b", "nested"), ("a", "file")]),
            ("dir_then_f", [("a/", b""), ("a", "file")]),
            ("f_then_dir", [("a", "file"), ("a/", b"")]),
        )
        for label, entries in cases:
            with self.subTest(case=label):
                zp = make_zip(self.p(f"clash_{label}.zip"), entries)
                rep = self.inspect(zp)
                self.assertEqual(rep["exit_code"], 2)
                self.assertIn("PATH_CONFLICT", finding_codes(rep))
                out = self.p(f"out_clash_{label}")
                res = self.run_cli(zp, "--extract", out)
                self.assertEqual(res.returncode, 2)
                self.assertFalse(os.path.exists(out))

    def test_render_report_escapes_ansi_control_sequences(self):
        zp = make_zip(self.p("ansi.zip"), [("evil\x1b[2Jname.txt", "x")])
        rep = self.inspect(zp)
        rendered = pandora.render_report(rep, no_color=True)
        self.assertNotIn("\x1b[2J", rendered)
        self.assertIn("\\x1b[2J", rendered)

    def test_safe_extract_midstream_bomb_cleans_staging_and_leaves_no_partial_files(self):
        zp = make_zip(self.p("midbomb.zip"), [("a.bin", b"A" * 600), ("b.bin", b"B" * 600)])
        out = self.p("midbomb_out")
        before = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith(".pandora_")}
        with self.assertRaises(ValueError):
            pandora.safe_extract(zp, "zip", out, 1000)
        after = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith(".pandora_")}
        self.assertFalse(os.path.exists(out))
        self.assertEqual(after - before, set())

    def test_clean_tar_variants(self):
        members = [
            {"name": "sub/", "type": tarfile.DIRTYPE},
            {"name": "sub/file.txt", "data": b"tar payload"},
            {"name": "sub/empty.txt", "data": b""},
            {"name": "sub/café.txt", "data": "naïve".encode("utf-8")},
            {"name": "emptydir/", "type": tarfile.DIRTYPE},
        ]
        for ext, mode, expected_fmt in (
            ("tar", "w", "tar"),
            ("tar.gz", "w:gz", "tar.gz"),
            ("tar.bz2", "w:bz2", "tar.bz2"),
            ("tar.xz", "w:xz", "tar.xz"),
        ):
            with self.subTest(fmt=expected_fmt):
                tp = make_tar(self.p(f"clean.{ext}"), members, mode=mode)
                rep = self.inspect(tp)
                self.assertEqual(rep["exit_code"], 0)
                self.assertEqual(rep["format"], expected_fmt)
                out = self.p(f"out_{ext}")
                res = self.run_cli(tp, "--extract", out)
                self.assertEqual(res.returncode, 0, res.stderr)
                files = tree_files(out)
                self.assertEqual(files["sub/file.txt"], b"tar payload")
                self.assertEqual(files["sub/empty.txt"], b"")
                self.assertEqual(files["sub/café.txt"], "naïve".encode("utf-8"))
                self.assertIn("emptydir/", files)

    def test_extract_into_existing_dir(self):
        zp = make_zip(self.p("exist.zip"), [("new.txt", "hi")])
        out = self.p("already")
        os.makedirs(out)
        with open(os.path.join(out, "keep.txt"), "w") as fh:
            fh.write("old")
        res = self.run_cli(zp, "--extract", out)
        self.assertEqual(res.returncode, 0)
        with open(os.path.join(out, "keep.txt")) as fh:
            self.assertEqual(fh.read(), "old")
        with open(os.path.join(out, "new.txt")) as fh:
            self.assertEqual(fh.read(), "hi")

    def test_zip_utf8_filename_no_false_lfh_mismatch(self):
        zp = make_zip(self.p("utf8.zip"), [("日本語/ファイル.txt", "ok")])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0)
        self.assertNotIn("LFH_MISMATCH", finding_codes(rep))

    # --- Path traversal & absolute path attacks ---

    def test_zip_slip_unix(self):
        zp = make_zip(self.p("slip1.zip"), [("../evil", "x")])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("ZIP_SLIP", finding_codes(rep))

    def test_zip_slip_backslash(self):
        zp = make_zip(self.p("slip2.zip"), [("a\\..\\..\\b", "x")])
        rep = self.inspect(zp)
        self.assertIn("ZIP_SLIP", finding_codes(rep))

    def test_zip_slip_deep(self):
        zp = make_zip(self.p("slip3.zip"), [("a/b/../../../c", "x")])
        self.assertIn("ZIP_SLIP", finding_codes(self.inspect(zp)))

    def test_tar_slip(self):
        tp = make_tar(self.p("slip.tar"), [{"name": "../../etc/passwd", "data": b"x"}])
        self.assertIn("ZIP_SLIP", finding_codes(self.inspect(tp)))

    def test_abs_posix(self):
        zp = make_zip(self.p("abs1.zip"), [("/etc/passwd", "x")])
        self.assertIn("ABS_PATH", finding_codes(self.inspect(zp)))

    def test_abs_windows_drive_backslash(self):
        zp = make_zip(self.p("abs2.zip"), [("C:\\Windows\\win.ini", "x")])
        self.assertIn("ABS_PATH", finding_codes(self.inspect(zp)))

    def test_abs_windows_drive_slash(self):
        zp = make_zip(self.p("abs3.zip"), [("C:/Windows/win.ini", "x")])
        self.assertIn("ABS_PATH", finding_codes(self.inspect(zp)))

    def test_abs_unc_backslash(self):
        zp = make_zip(self.p("abs4.zip"), [("\\\\host\\share\\evil", "x")])
        self.assertIn("ABS_PATH", finding_codes(self.inspect(zp)))

    def test_abs_unc_slash(self):
        zp = make_zip(self.p("abs5.zip"), [("//host/share/evil", "x")])
        self.assertIn("ABS_PATH", finding_codes(self.inspect(zp)))

    # --- Symlink & hardlink attacks ---

    def test_zip_direct_symlink_escape_abs(self):
        zp = make_zip(self.p("sym1.zip"), [("lnk", "/etc/passwd", {"symlink": True})])
        rep = self.inspect(zp)
        self.assertIn("SYMLINK_ESCAPE", finding_codes(rep))
        self.assertEqual(rep["entries"][0]["resolved"], "/etc/passwd")

    def test_zip_direct_symlink_escape_rel(self):
        zp = make_zip(self.p("sym2.zip"), [("sub/lnk", "../../etc", {"symlink": True})])
        rep = self.inspect(zp)
        self.assertIn("SYMLINK_ESCAPE", finding_codes(rep))

    def test_zip_safe_internal_symlink(self):
        zp = make_zip(self.p("sym_ok.zip"), [
            ("real/", b""),
            ("real/a.txt", "ok"),
            ("link", "real", {"symlink": True}),
            ("link/a.txt", "still inside"),
        ])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0)

    def test_zip_nstep_symlink_chain_escape(self):
        zp = make_zip(self.p("chain.zip"), [
            ("a", "b", {"symlink": True}),
            ("b", "c", {"symlink": True}),
            ("c", "/etc", {"symlink": True}),
            ("a/passwd", "root"),
        ])
        rep = self.inspect(zp)
        self.assertIn("SYMLINK_CHAIN_ESCAPE", finding_codes(rep))
        self.assertEqual(rep["entries"][-1]["resolved"], "/etc/passwd")
        rendered = pandora.render_report(rep, no_color=True)
        self.assertIn("a/passwd ──► /etc/passwd", rendered)

    def test_zip_relative_symlink_chain_escape(self):
        zp = make_zip(self.p("chain_rel.zip"), [
            ("a", "b", {"symlink": True}),
            ("b", "../..", {"symlink": True}),
            ("a/pwn", "x"),
        ])
        rep = self.inspect(zp)
        self.assertIn("SYMLINK_CHAIN_ESCAPE", finding_codes(rep))

    def test_symlink_parent_dot_resolution_bypass_zip_and_tar(self):
        # a/ (dir), a/b -> . (symlink), a/b/l -> ../../x (escapes root to ../x)
        zp = make_zip(self.p("parent_dot.zip"), [
            ("a/", b""),
            ("a/b", ".", {"symlink": True}),
            ("a/b/l", "../../x", {"symlink": True}),
        ])
        zrep = self.inspect(zp)
        self.assertEqual(zrep["exit_code"], 2)
        self.assertIn("SYMLINK_ESCAPE", finding_codes(zrep))
        self.assertEqual(zrep["entries"][-1]["resolved"], "../x")

        tp = make_tar(self.p("parent_dot.tar"), [
            {"name": "a/", "type": tarfile.DIRTYPE},
            {"name": "a/b", "type": tarfile.SYMTYPE, "linkname": "."},
            {"name": "a/b/l", "type": tarfile.SYMTYPE, "linkname": "../../x"},
        ])
        trep = self.inspect(tp)
        self.assertEqual(trep["exit_code"], 2)
        self.assertIn("SYMLINK_ESCAPE", finding_codes(trep))
        self.assertEqual(trep["entries"][-1]["resolved"], "../x")

    def test_extract_refuses_dest_file_dir_conflict_atomically(self):
        dest = self.p("dest_clash")
        os.makedirs(dest)
        blocker = os.path.join(dest, "d")
        with open(blocker, "wb") as fh:
            fh.write(b"existing file")
        zp = make_zip(self.p("dest_clash.zip"), [("a.txt", "first"), ("d/x", "nested")])
        res = self.run_cli(zp, "--extract", dest)
        self.assertEqual(res.returncode, 3)
        self.assertFalse(os.path.exists(os.path.join(dest, "a.txt")))
        with open(blocker, "rb") as fh:
            self.assertEqual(fh.read(), b"existing file")

    def test_zip_symlink_self_loop(self):
        zp = make_zip(self.p("loop1.zip"), [("a", "a", {"symlink": True})])
        self.assertIn("SYMLINK_LOOP", finding_codes(self.inspect(zp)))

    def test_zip_symlink_mutual_loop(self):
        zp = make_zip(self.p("loop2.zip"), [
            ("a", "b", {"symlink": True}),
            ("b", "a", {"symlink": True}),
        ])
        self.assertIn("SYMLINK_LOOP", finding_codes(self.inspect(zp)))

    def test_zip_symlink_long_hop_loop(self):
        entries = [(f"l{i}", f"l{i+1}", {"symlink": True}) for i in range(18)]
        entries.append(("l0/x", "payload"))
        zp = make_zip(self.p("loop18.zip"), entries)
        # No loop actually, just deep valid chain > MAX_HOPS -> flagged as SYMLINK_LOOP
        self.assertIn("SYMLINK_LOOP", finding_codes(self.inspect(zp)))

    def test_zip_symlink_bounded_payload(self):
        zp = make_zip(self.p("bigsym.zip"), [("lnk", "x" * 10000, {"symlink": True})])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 0)
        self.assertEqual(rep["entries"][0]["kind"], "symlink")

    def test_tar_hardlink_escape_abs(self):
        tp = make_tar(self.p("hl1.tar"), [
            {"name": "hl", "type": tarfile.LNKTYPE, "linkname": "/etc/shadow"}
        ])
        rep = self.inspect(tp)
        self.assertIn("SYMLINK_ESCAPE", finding_codes(rep))
        self.assertEqual(rep["entries"][0]["resolved"], "/etc/shadow")

    def test_tar_hardlink_escape_rel(self):
        tp = make_tar(self.p("hl2.tar"), [
            {"name": "hl", "type": tarfile.LNKTYPE, "linkname": "../secret"}
        ])
        self.assertIn("SYMLINK_ESCAPE", finding_codes(self.inspect(tp)))

    def test_tar_hardlink_via_symlink_escape(self):
        tp = make_tar(self.p("hl_sym.tar"), [
            {"name": "d", "type": tarfile.SYMTYPE, "linkname": "/etc"},
            {"name": "hl", "type": tarfile.LNKTYPE, "linkname": "d/passwd"},
        ])
        self.assertIn("SYMLINK_ESCAPE", finding_codes(self.inspect(tp)))

    def test_tar_symlink_chain_escape(self):
        tp = make_tar(self.p("tar_chain.tar"), [
            {"name": "a", "type": tarfile.SYMTYPE, "linkname": "b"},
            {"name": "b", "type": tarfile.SYMTYPE, "linkname": "/tmp"},
            {"name": "a/drop", "data": b"boom"},
        ])
        rep = self.inspect(tp)
        self.assertIn("SYMLINK_CHAIN_ESCAPE", finding_codes(rep))
        self.assertEqual(rep["entries"][-1]["resolved"], "/tmp/drop")

    # --- ZIP binary header attacks ---

    def test_zip_lfh_mismatch(self):
        zp = make_zip(self.p("lfh.zip"), [("innocent.txt", "data")])
        with zipfile.ZipFile(zp, "r") as zf:
            off = zf.getinfo("innocent.txt").header_offset + 30
        with open(zp, "rb") as fh:
            raw = bytearray(fh.read())
        raw[off:off + 12] = b"evil_run.exe"
        with open(zp, "wb") as fh:
            fh.write(raw)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("LFH_MISMATCH", finding_codes(rep))

    def test_zip_overlap_spans(self):
        zp = make_zip(self.p("overlap.zip"), [("a.txt", "A" * 50), ("b.txt", "B" * 50)],
                      compression=zipfile.ZIP_STORED)
        # Point b.txt's CD header_offset (offset +42) to 0 so it overlaps a.txt
        patch_cd_field(zp, 1, 42, "<I", 0)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("ZIP_OVERLAP", finding_codes(rep))

    def test_zip_invalid_lfh_signature(self):
        zp = make_zip(self.p("bad_lfh.zip"), [("a.txt", "hi")])
        with open(zp, "rb") as fh:
            raw = bytearray(fh.read())
        raw[0:4] = b"XXXX"
        with open(zp, "wb") as fh:
            fh.write(raw)
        self.assertEqual(self.inspect(zp)["exit_code"], 3)

    # --- SOTA 2026 CVE & parser-differential PoCs ---

    def test_cve_2026_115905_zip_cloaking_lfh_swap(self):
        zp = make_zip(self.p("cloak.zip"), [("safe_doc.txt", "benign")])
        with open(zp, "rb") as fh:
            raw = bytearray(fh.read())
        raw[30:42] = b"drop_run.exe"
        with open(zp, "wb") as fh:
            fh.write(raw)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("LFH_MISMATCH", finding_codes(rep))

    def test_ghsa_vjvj_lfh_cd_size_and_crc_mismatch(self):
        for field_off, label in ((14, "crc"), (18, "csize"), (22, "usize")):
            with self.subTest(field=label):
                zp = make_zip(self.p(f"uv_{label}.zip"), [("pkg.py", "print(1)")], compression=zipfile.ZIP_STORED)
                with open(zp, "rb") as fh:
                    raw = bytearray(fh.read())
                struct.pack_into("<I", raw, field_off, 9999)
                with open(zp, "wb") as fh:
                    fh.write(raw)
                rep = self.inspect(zp)
                self.assertEqual(rep["exit_code"], 2)
                self.assertIn("LFH_SIZE_MISMATCH", finding_codes(rep))

    def test_zip_data_descriptor_match_and_mismatch(self):
        payload = b"streamed content"
        name = b"stream.txt"
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        sz = len(payload)
        for with_sig, bad, expect_code in ((True, False, 0), (False, False, 0), (True, True, 2)):
            with self.subTest(with_sig=with_sig, bad=bad):
                lfh = struct.pack("<4s3H4x3I2H", b"PK\x03\x04", 20, 0x8, 0, 0, 0, 0, len(name), 0) + name
                dd_vals = (crc ^ 1, sz, sz) if bad else (crc, sz, sz)
                dd = (b"PK\x07\x08" if with_sig else b"") + struct.pack("<3I", *dd_vals)
                cd_off = len(lfh) + len(payload) + len(dd)
                cd = struct.pack("<4s4H4x3I5H2I", b"PK\x01\x02", 20, 20, 0x8, 0, crc, sz, sz,
                                 len(name), 0, 0, 0, 0, 0, 0) + name
                eocd = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), cd_off, 0)
                zp = self.p(f"dd_{int(with_sig)}_{int(bad)}.zip")
                with open(zp, "wb") as fh:
                    fh.write(lfh + payload + dd + cd + eocd)
                rep = self.inspect(zp)
                self.assertEqual(rep["exit_code"], expect_code)
                if bad:
                    self.assertIn("DD_SIZE_MISMATCH", finding_codes(rep))
                else:
                    self.assertNotIn("DD_SIZE_MISMATCH", finding_codes(rep))
                    self.assertNotIn("LFH_SIZE_MISMATCH", finding_codes(rep))

    def test_cve_2026_0866_zombie_zip_spoofed_method_and_crc(self):
        zp = make_zip(self.p("zombie.zip"), [("a.txt", "hello world")], compression=zipfile.ZIP_STORED)
        with open(zp, "rb") as fh:
            raw = bytearray(fh.read())
        # Spoof LFH method (offset 8) to DEFLATED=8 and LFH CRC (offset 14) to garbage
        struct.pack_into("<H", raw, 8, zipfile.ZIP_DEFLATED)
        struct.pack_into("<I", raw, 14, 0xDEADBEEF)
        with open(zp, "wb") as fh:
            fh.write(raw)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("LFH_MISMATCH", finding_codes(rep))
        self.assertIn("LFH_SIZE_MISMATCH", finding_codes(rep))

    def test_concatenated_multi_zip_and_polyglot_prefix(self):
        z1 = make_zip(self.p("part1.zip"), [("decoy.txt", "clean")])
        z2 = make_zip(self.p("part2.zip"), [("payload.txt", "second")])
        concat = self.p("concat.zip")
        with open(z1, "rb") as f1, open(z2, "rb") as f2, open(concat, "wb") as out:
            out.write(f1.read() + f2.read())
        rep = self.inspect(concat)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("MULTI_ZIP_EOCD", finding_codes(rep))
        self.assertIn("POLYGLOT_PREFIX", finding_codes(rep))

        # Polyglot prefix alone (no second EOCD) -> WARN only
        poly = self.p("poly.zip")
        with open(z1, "rb") as f1, open(poly, "wb") as out:
            out.write(b"#!/bin/sh\necho hi\n" + f1.read())
        prep = self.inspect(poly)
        self.assertEqual(prep["exit_code"], 1)
        self.assertIn("POLYGLOT_PREFIX", finding_codes(prep))
        self.assertNotIn("MULTI_ZIP_EOCD", finding_codes(prep))

        # Nested ZIP inside entry payload must NOT trigger MULTI_ZIP_EOCD
        with open(z1, "rb") as f1:
            inner_bytes = f1.read()
        nested = make_zip(self.p("nested_ok.zip"), [("inner.zip", inner_bytes)], compression=zipfile.ZIP_STORED)
        nrep = self.inspect(nested)
        self.assertEqual(nrep["exit_code"], 1)
        self.assertIn("NESTED_ARCHIVE", finding_codes(nrep))
        self.assertNotIn("MULTI_ZIP_EOCD", finding_codes(nrep))

    def test_cve_2026_11940_tar_hardlink_to_symlink_depth_shift(self):
        tp = make_tar(self.p("cve11940.tar"), [
            {"name": "sub/lnk", "type": tarfile.SYMTYPE, "linkname": "../ok.txt"},
            {"name": "hl", "type": tarfile.LNKTYPE, "linkname": "sub/lnk"},
        ])
        rep = self.inspect(tp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("HARDLINK_TO_SYMLINK", finding_codes(rep))

    # --- Bombs & spoofed sizes ---

    def test_zip_ratio_bomb(self):
        zp = make_zip(self.p("ratio.zip"), [("bomb.bin", b"\x00" * 150_000)])
        rep = self.inspect(zp, max_ratio=50.0)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("BOMB_RATIO", finding_codes(rep))

    def test_zip_small_file_no_ratio_false_positive(self):
        zp = make_zip(self.p("small_zeros.zip"), [("tiny.bin", b"\x00" * 10_000)])
        rep = self.inspect(zp, max_ratio=2.0)
        self.assertNotIn("BOMB_RATIO", finding_codes(rep))

    def test_zip_total_size_bomb_single_and_cumulative(self):
        zp1 = make_zip(self.p("tot1.zip"), [("big.bin", b"A" * 2048)])
        self.assertIn("BOMB_TOTAL_SIZE", finding_codes(self.inspect(zp1, max_bytes=1024)))
        zp2 = make_zip(self.p("tot2.zip"), [("a.bin", b"A" * 700), ("b.bin", b"B" * 700)])
        self.assertIn("BOMB_TOTAL_SIZE", finding_codes(self.inspect(zp2, max_bytes=1024)))

    def test_zip_file_count_bomb(self):
        zp = make_zip(self.p("many.zip"), [(f"f{i}.txt", "x") for i in range(10)])
        self.assertIn("FILE_COUNT_BOMB", finding_codes(self.inspect(zp, max_files=5)))

    def test_zip_spoofed_zero_compress_size(self):
        zp = make_zip(self.p("spoof0.zip"), [("f.txt", "hello world")])
        patch_cd_field(zp, 0, 20, "<I", 0)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("SPOOFED_SIZE", finding_codes(rep))

    def test_zip_spoofed_smaller_file_size(self):
        zp = make_zip(self.p("spoof_sm.zip"), [("f.txt", "A" * 1000)], compression=zipfile.ZIP_STORED)
        # Patch CD uncompressed file_size (offset +24) to 10 bytes
        patch_cd_field(zp, 0, 24, "<I", 10)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("SPOOFED_SIZE", finding_codes(rep))

    def test_zip_spoofed_smaller_deflated_file_size(self):
        zp = make_zip(self.p("spoof_def.zip"), [("f.txt", "A" * 1000)], compression=zipfile.ZIP_DEFLATED)
        patch_cd_field(zp, 0, 24, "<I", 10)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("SPOOFED_SIZE", finding_codes(rep))

    def test_tar_gz_streaming_bomb_exits_early(self):
        # Write a .tar.gz whose first header claims 500 MB (far > default 100 MB) without 500 MB data
        tp = self.p("bomb.tar.gz")
        with tarfile.open(tp, "w:gz") as tf:
            ti = tarfile.TarInfo("huge.bin")
            ti.size = 500_000_000
            # Write header directly into tarfile's underlying file object to avoid emitting 500 MB
            tf.fileobj.write(ti.tobuf())
        rep = self.inspect(tp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("STREAM_BOMB", finding_codes(rep))

    def test_tar_cumulative_total_bomb(self):
        tp = make_tar(self.p("t_tot.tar"), [
            {"name": "a.bin", "data": b"A" * 800},
            {"name": "b.bin", "data": b"B" * 800},
        ])
        self.assertIn("BOMB_TOTAL_SIZE", finding_codes(self.inspect(tp, max_bytes=1024)))

    def test_tar_file_count_bomb(self):
        tp = make_tar(self.p("t_many.tar"), [{"name": f"f{i}", "data": b"x"} for i in range(8)])
        self.assertIn("FILE_COUNT_BOMB", finding_codes(self.inspect(tp, max_files=3)))

    def test_tar_negative_size(self):
        tp = self.p("neg.tar")
        ti = tarfile.TarInfo("neg.bin")
        raw = bytearray(ti.tobuf(tarfile.GNU_FORMAT))
        # GNU base-256 negative number for size at offset 124 (0xff prefix)
        raw[124:136] = b"\xff" * 12
        raw[148:156] = b"        "
        raw[148:156] = f"{sum(raw):06o}\x00 ".encode("ascii")
        with open(tp, "wb") as fh:
            fh.write(raw + b"\x00" * 1024)
        rep = self.inspect(tp)
        # Python tarfile rejects GNU negative base-256 offsets with ReadError -> exit 3
        self.assertIn(rep["exit_code"], (2, 3))
        self.assertTrue(finding_codes(rep) & {"SPOOFED_SIZE", "ARCHIVE_ERROR"})

    # --- TAR special members ---

    def test_tar_sparse_bomb(self):
        tp = make_sparse_tar(self.p("sparse.tar"))
        rep = self.inspect(tp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("SPARSE_BOMB", finding_codes(rep))

    def test_tar_special_files_fifo_and_devs(self):
        for kind, label in ((tarfile.FIFOTYPE, "fifo"), (tarfile.CHRTYPE, "chr"), (tarfile.BLKTYPE, "blk")):
            with self.subTest(kind=label):
                tp = make_tar(self.p(f"{label}.tar"), [{"name": label, "type": kind}])
                rep = self.inspect(tp)
                self.assertEqual(rep["exit_code"], 2)
                self.assertIn("SPECIAL_FILE", finding_codes(rep))

    def test_tar_setuid_and_setgid(self):
        for mode, label in ((0o4755, "suid"), (0o2755, "sgid")):
            with self.subTest(mode=label):
                tp = make_tar(self.p(f"{label}.tar"), [{"name": label, "data": b"x", "mode": mode}])
                rep = self.inspect(tp)
                self.assertEqual(rep["exit_code"], 2)
                self.assertIn("SETUID_BIT", finding_codes(rep))

    # --- Duplicates, Unicode, control chars, nested archives ---

    def test_duplicate_entry_zip_and_tar(self):
        zp = make_zip(self.p("dup.zip"), [("a.txt", "1"), ("a.txt", "2")])
        self.assertIn("DUPLICATE_ENTRY", finding_codes(self.inspect(zp)))
        tp = make_tar(self.p("dup.tar"), [{"name": "a.txt", "data": b"1"}, {"name": "a.txt", "data": b"2"}])
        self.assertIn("DUPLICATE_ENTRY", finding_codes(self.inspect(tp)))

    def test_case_collision(self):
        zp = make_zip(self.p("case.zip"), [("Readme.md", "1"), ("readme.md", "2")])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 1)
        self.assertIn("CASE_COLLISION", finding_codes(rep))

    def test_nfc_nfd_collision(self):
        nfc = unicodedata.normalize("NFC", "café.txt")
        nfd = unicodedata.normalize("NFD", "café.txt")
        self.assertNotEqual(nfc, nfd)
        zp = make_zip(self.p("norm.zip"), [(nfc, "1"), (nfd, "2")])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 1)
        self.assertIn("CASE_COLLISION", finding_codes(rep))

    def test_null_byte_in_name_and_tar_link(self):
        tp = self.p("pax_null.tar")
        with tarfile.open(tp, "w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo("safe")
            ti.type = tarfile.SYMTYPE
            ti.pax_headers = {"path": "good\x00evil", "linkpath": "ok\x00/etc/passwd"}
            tf.addfile(ti)
        rep = self.inspect(tp)
        nulls = [f for f in rep["findings"] if f["code"] == "NULL_BYTE"]
        self.assertEqual(len(nulls), 2)
        zp = make_zip(self.p("null.zip"), [("good_evil", "x")])
        with open(zp, "rb") as fh:
            raw = fh.read().replace(b"good_evil", b"good\x00evil")
        with open(zp, "wb") as fh:
            fh.write(raw)
        zrep = self.inspect(zp)
        self.assertIn("NULL_BYTE", finding_codes(zrep))
        self.assertIn("LFH_MISMATCH", finding_codes(zrep))

    def test_unicode_bidi_chars(self):
        for cp in (0x202E, 0x202A, 0x2066, 0x2069, 0x200E, 0x200F):
            with self.subTest(cp=hex(cp)):
                zp = make_zip(self.p(f"bidi_{cp:x}.zip"), [(f"a{chr(cp)}b.txt", "x")])
                rep = self.inspect(zp)
                self.assertEqual(rep["exit_code"], 2)
                self.assertIn("UNICODE_BIDI", finding_codes(rep))

    def test_invisible_and_control_chars(self):
        for ch, label in (("\u200b", "zwsp"), ("\ufeff", "bom")):
            with self.subTest(char=label):
                zp = make_zip(self.p(f"inv_{label}.zip"), [(f"a{ch}b.txt", "x")])
                rep = self.inspect(zp)
                self.assertEqual(rep["exit_code"], 1)
                self.assertIn("INVISIBLE_CHAR", finding_codes(rep))
        for ch, label in (("\x07", "bel"), ("\x1b", "esc"), ("\n", "lf")):
            with self.subTest(char=label):
                zp = make_zip(self.p(f"ctl_{label}.zip"), [(f"x{ch}SUMMARY.txt", "x")])
                out = self.p(f"ctl_out_{label}")
                res = self.run_cli(zp, "--extract", out)
                self.assertEqual(res.returncode, 2)
                self.assertFalse(os.path.exists(out))
                self.assertIn("CONTROL_CHAR", finding_codes(self.inspect(zp)))

    def test_extract_reports_skipped_links(self):
        zp = make_zip(self.p("safe_links.zip"), [("f.txt", "ok"), ("l", "f.txt", {"symlink": True})])
        zout = self.p("zout_links")
        res = self.run_cli(zp, "--extract", zout)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(sorted(os.listdir(zout)), ["f.txt"])
        self.assertIn("skipped 1 link(s)", res.stderr)

        tp = make_tar(self.p("safe_links.tar"), [
            {"name": "f.txt", "data": b"ok"},
            {"name": "sym", "type": tarfile.SYMTYPE, "linkname": "f.txt"},
            {"name": "hl", "type": tarfile.LNKTYPE, "linkname": "f.txt"},
        ])
        tout = self.p("tout_links")
        res = self.run_cli(tp, "--json", "--extract", tout)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["exit_code"], 0)
        self.assertEqual(sorted(os.listdir(tout)), ["f.txt"])
        self.assertIn("skipped 2 link(s)", res.stderr)

    def test_nested_archives_and_dir_not_flagged(self):
        zp = make_zip(self.p("nested.zip"), [
            ("inner.zip", b"x"), ("inner.tar", b"x"), ("inner.tgz", b"x"),
            ("inner.gz", b"x"), ("inner.bz2", b"x"), ("inner.xz", b"x"),
            ("folder.zip/", b""),
        ])
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 1)
        nested = [f["entry"] for f in rep["findings"] if f["code"] == "NESTED_ARCHIVE"]
        self.assertEqual(len(nested), 6)
        self.assertNotIn("folder.zip/", nested)

    # --- Encrypted ZIP & CRC mismatch ---

    def test_encrypted_zip_warn_and_extract_skips(self):
        zp = make_encrypted_zip(self.p("enc.zip"))
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 1)
        self.assertIn("ENCRYPTED", finding_codes(rep))
        out = self.p("out_enc")
        res = self.run_cli(zp, "--extract", out)
        self.assertEqual(res.returncode, 1)

    def test_zip_crc_mismatch(self):
        zp = make_zip(self.p("crc.zip"), [("data.txt", "hello world")], compression=zipfile.ZIP_STORED)
        # Flip one payload byte after local header (30 + 8 = 38)
        with open(zp, "rb") as fh:
            raw = bytearray(fh.read())
        raw[38] ^= 0xFF
        with open(zp, "wb") as fh:
            fh.write(raw)
        rep = self.inspect(zp)
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("CRC_MISMATCH", finding_codes(rep))

    # --- Corrupt, missing, truncated inputs (exit 3, zero tracebacks) ---

    def test_error_exit_3_cases(self):
        missing = self.p("nope.zip")
        empty = self.p("empty.bin")
        open(empty, "wb").close()
        garbage = self.p("garbage.bin")
        with open(garbage, "wb") as fh:
            fh.write(os.urandom(256))
        trunc_zip = make_zip(self.p("tz.zip"), [("a.txt", "hello" * 20)])
        with open(trunc_zip, "rb") as fh:
            data = fh.read()[:15]
        with open(trunc_zip, "wb") as fh:
            fh.write(data)
        trunc_tar = make_tar(self.p("tt.tar"), [{"name": "a.txt", "data": b"A" * 2048}])
        with open(trunc_tar, "rb") as fh:
            data = fh.read()[:700]
        with open(trunc_tar, "wb") as fh:
            fh.write(data)
        trunc_gz = make_tar(self.p("tg.tar.gz"), [{"name": "a.txt", "data": b"A" * 2048}], mode="w:gz")
        with open(trunc_gz, "rb") as fh:
            data = fh.read()[:20]
        with open(trunc_gz, "wb") as fh:
            fh.write(data)
        for target in (missing, self.dir, empty, garbage, trunc_zip, trunc_tar, trunc_gz):
            with self.subTest(target=os.path.basename(target)):
                res = self.run_cli(target)
                self.assertEqual(res.returncode, 3, res.stdout + res.stderr)
                self.assertNotIn("Traceback", res.stderr)

    def test_unsupported_zip_compression_exit_3(self):
        zp = make_zip(self.p("unsup.zip"), [("a.txt", "hello")], compression=zipfile.ZIP_STORED)
        # Set LFH and CD compression method to 99 (unsupported)
        with open(zp, "rb") as fh:
            raw = bytearray(fh.read())
        struct.pack_into("<H", raw, 8, 99)
        cd = raw.index(b"PK\x01\x02")
        struct.pack_into("<H", raw, cd + 10, 99)
        with open(zp, "wb") as fh:
            fh.write(raw)
        res = self.run_cli(zp)
        self.assertEqual(res.returncode, 3)
        self.assertNotIn("Traceback", res.stderr)

    # --- CLI contracts ---

    def test_cli_json_schema_and_exit_codes(self):
        clean = make_zip(self.p("j_clean.zip"), [("ok.txt", "hi")])
        warn = make_zip(self.p("j_warn.zip"), [("inner.zip", b"x")])
        bad = make_zip(self.p("j_bad.zip"), [("../pwn", "x")])
        for path, expected in ((clean, 0), (warn, 1), (bad, 2), (self.p("miss.zip"), 3)):
            res = self.run_cli(path, "--json")
            self.assertEqual(res.returncode, expected)
            data = json.loads(res.stdout)
            for key in ("archive", "format", "entries", "findings", "summary", "exit_code"):
                self.assertIn(key, data)
            self.assertEqual(data["exit_code"], expected)

    def test_cli_extract_refuses_threats_leaves_dir_untouched(self):
        bad = make_zip(self.p("refuse.zip"), [("safe.txt", "ok"), ("../evil.txt", "no")])
        out = self.p("should_not_exist")
        res = self.run_cli(bad, "--extract", out)
        self.assertEqual(res.returncode, 2)
        self.assertFalse(os.path.exists(out))

    def test_cli_demo_and_no_color_and_missing_arg(self):
        res = self.run_cli("--demo", "--no-color")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("ZIP_SLIP", res.stdout)
        self.assertIn("SYMLINK_CHAIN_ESCAPE", res.stdout)
        self.assertIn("LFH_MISMATCH", res.stdout)
        self.assertIn("BOMB_RATIO", res.stdout)
        self.assertIn("UNICODE_BIDI", res.stdout)
        self.assertIn("SPECIAL_FILE", res.stdout)
        self.assertIn("SETUID_BIT", res.stdout)
        self.assertNotIn("\033[", res.stdout)
        res_empty = self.run_cli()
        self.assertEqual(res_empty.returncode, 3)

    def test_cli_no_color_env(self):
        zp = make_zip(self.p("nc.zip"), [("a.txt", "ok")])
        res = self.run_cli(zp, env={"NO_COLOR": "1"})
        self.assertEqual(res.returncode, 0)
        self.assertNotIn("\033[", res.stdout)

    # --- Seeded Fuzz Test (200 mutated archives) ---

    def test_seeded_fuzz_200_mutated_archives(self):
        rng = random.Random(42)
        fz_zip = make_zip(self.p("fz_base.zip"), [("dir/a.txt", "hello world" * 10), ("b.txt", "123")])
        fz_tar = make_tar(self.p("fz_base.tar"), [
            {"name": "dir/a.txt", "data": b"tar data" * 10},
            {"name": "lnk", "type": tarfile.SYMTYPE, "linkname": "dir/a.txt"},
        ])
        with open(fz_zip, "rb") as fh:
            base_zip = fh.read()
        with open(fz_tar, "rb") as fh:
            base_tar = fh.read()
        fuzz_path = self.p("fuzz_input")
        for i in range(200):
            src = bytearray(base_zip if i % 2 == 0 else base_tar)
            op = rng.choice(("flip", "truncate", "splice", "zero"))
            if op == "flip":
                for _ in range(rng.randint(1, 8)):
                    src[rng.randrange(len(src))] ^= rng.randint(1, 255)
            elif op == "truncate":
                src = src[:rng.randint(0, len(src))]
            elif op == "splice":
                a = rng.randrange(len(src))
                b = min(len(src), a + rng.randint(1, 24))
                src[a:b] = rng.randbytes(b - a)
            else:
                a = rng.randrange(len(src))
                src[a:min(len(src), a + 16)] = b"\x00" * min(16, len(src) - a)
            with open(fuzz_path, "wb") as fh:
                fh.write(src)
            rep = self.inspect(fuzz_path, max_bytes=1_000_000, max_ratio=50.0, max_files=200)
            self.assertIn(rep["exit_code"], (0, 1, 2, 3), f"fuzz case {i} op={op}")

    # --- Differential Test vs tarfile.extractall(filter="data") ---

    def test_differential_tar_extraction_matches_stdlib(self):
        members = [
            {"name": "alpha/", "type": tarfile.DIRTYPE},
            {"name": "alpha/one.txt", "data": b"first file\n"},
            {"name": "alpha/nested/two.bin", "data": bytes(range(256))},
            {"name": "empty.dat", "data": b""},
        ]
        for ext, mode in (("tar", "w"), ("tar.gz", "w:gz")):
            with self.subTest(ext=ext):
                tp = make_tar(self.p(f"diff.{ext}"), members, mode=mode)
                out_p = self.p(f"diff_p_{ext}")
                out_s = self.p(f"diff_s_{ext}")
                res = self.run_cli(tp, "--extract", out_p)
                self.assertEqual(res.returncode, 0, res.stderr)
                os.makedirs(out_s)
                with tarfile.open(tp, "r:*") as tf:
                    if hasattr(tarfile, "data_filter"):
                        tf.extractall(out_s, filter="data")
                    else:
                        tf.extractall(out_s)
                self.assertEqual(tree_files(out_p), tree_files(out_s))

    # --- Sprint Compliance Gate ---

    def test_sprint_compliance_gate(self):
        with open(SCRIPT, encoding="utf-8") as fh:
            src = fh.read()
        rows = src.splitlines()
        long_lines = [(i + 1, len(r)) for i, r in enumerate(rows) if len(r) > 120]
        self.assertEqual(long_lines, [], f"Lines > 120 chars: {long_lines}")
        tree = ast.parse(src)
        code = set()
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type not in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE,
                                tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER):
                code.update(range(tok.start[0], tok.end[0] + 1))
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if ast.get_docstring(node, clean=False) is not None:
                    doc = node.body[0]
                    others = {n.lineno for n in ast.walk(tree) if isinstance(n, ast.stmt) and n is not doc}
                    code -= set(range(doc.lineno, doc.end_lineno + 1)) - others
        self.assertLessEqual(len(code), 299, f"Counted lines {len(code)} > 299")
        self.assertLessEqual(len(code), 300)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], sys.stdlib_module_names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertIn(node.module.split(".")[0], sys.stdlib_module_names)


if __name__ == "__main__":
    unittest.main()
