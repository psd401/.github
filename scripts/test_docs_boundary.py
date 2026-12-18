# ABOUTME: Offline tests for docs_boundary.py, run on temporary git repos.
# ABOUTME: Run: python3 -I scripts/test_docs_boundary.py (CI: docs-boundary-test.yml).
"""Tests for docs_boundary.py: what is found, what fails a pull request, and
that no output line carries a matched value."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("docs_boundary", HERE / "docs_boundary.py")
db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(db)

ADDR = "10.20.30.40"

# MAC addresses the check must report are joined here at run time, so this
# file holds no address the check itself would report. The temporary repos
# the tests write still get the whole value. None of them is a real device.
MAC = ":".join(("00", "1a", "2b", "3c", "4d", "5e"))
MAC_DOTTED = ".".join(("001a", "2b3c", "4d5e"))
# Locally administered twins of documentation values: outside RFC 7042's
# documentation blocks, so they stay findings.
RANDOM_MAC = ":".join(("02", "00", "5e", "a1", "b2", "c3"))
RANDOM_MAC_DOTTED = ".".join(("0a00", "5ea1", "b2c3"))
LOCAL_BIT_MAC = ":".join(("02", "00", "5E", "00", "53", "01"))
LOCAL_BIT_MAC_DOTTED = ".".join(("0200", "5e00", "53a0"))


def sh(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


class Repo:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name)
        sh(self.path, "init", "-q", "-b", "main")
        sh(self.path, "config", "user.email", "t@example.invalid")
        sh(self.path, "config", "user.name", "t")

    def write(self, rel: str, text: str) -> None:
        f = self.path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)

    def commit(self) -> str:
        sh(self.path, "add", "-A")
        sh(self.path, "commit", "-q", "-m", "c")
        return sh(self.path, "rev-parse", "HEAD").strip()

    def run(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = db.main([str(self.path), *args])
        return code, out.getvalue()


class Findings(unittest.TestCase):
    def kinds(self, repo: Repo, *domains: str) -> list[tuple[str, int, str]]:
        return db.findings(repo.path, list(domains))

    def test_private_addresses_and_macs_outside_restricted(self) -> None:
        r = Repo()
        r.write("README.md", f"core is {ADDR}\n")
        r.write("tests/fixture.py", f'MAC = "{MAC}"\nV6 = "fd12:3456::1"\nDOT = "{MAC_DOTTED}"\n')
        r.write("docs/restricted/hosts.md", f"{ADDR}\n")
        r.write(".openwikiignore", "docs/restricted/\n")
        r.write("ok.md", "doc range 192.0.2.10, public 8.8.8.8, version 10.2.3\n")
        r.commit()
        self.assertEqual(sorted(self.kinds(r)), [
            ("README.md", 1, "restricted"),
            ("tests/fixture.py", 1, "restricted"),
            ("tests/fixture.py", 2, "restricted"),
            ("tests/fixture.py", 3, "restricted"),
        ])

    def test_documentation_macs_are_not_findings(self) -> None:
        r = Repo()
        r.write("tests/ok.py", 'A = "00:00:5E:00:53:01"\nB = "00-00-5e-00-53-ff"\nC = "0000.5e00.53a0"\n'
                               'D = "01:00:5E:90:10:07"\n')
        r.write("tests/randomized.py", f'A = "{RANDOM_MAC}"\nB = "{RANDOM_MAC_DOTTED}"\n')
        r.write("tests/bad.py", f'A = "{LOCAL_BIT_MAC}"\nB = "00:00:5E:00:53:01 {MAC}"\n'
                                f'C = "{LOCAL_BIT_MAC_DOTTED}"\n'
                                f'D = "00:00:5E:00:53:01 {ADDR}"\n')
        r.commit()
        self.assertEqual(sorted(self.kinds(r)), [
            ("tests/bad.py", 1, "restricted"),
            ("tests/bad.py", 2, "restricted"),
            ("tests/bad.py", 3, "restricted"),
            ("tests/bad.py", 4, "restricted"),
            ("tests/randomized.py", 1, "restricted"),
            ("tests/randomized.py", 2, "restricted"),
        ])

    def test_iac_files_and_allow_marker_exempt(self) -> None:
        r = Repo()
        r.write("main.tf", 'cidr_block = "10.0.0.0/16"\n')
        r.write("envs/prod.tfvars", 'subnet = "10.0.1.0/24"\n')
        r.write("tests/test_redact.py", f'assert redact("{ADDR}")  # docs-boundary: allow\nx = "{ADDR}"\n')
        r.commit()
        self.assertEqual(self.kinds(r), [("tests/test_redact.py", 2, "restricted")])

    def test_internal_domain_only_when_named(self) -> None:
        r = Repo()
        r.write("a.md", "ssh core1.net.example.org, mail me@example.org\n")
        r.commit()
        self.assertEqual(self.kinds(r), [])
        self.assertEqual(self.kinds(r, "example.org"), [("a.md", 1, "restricted")])

    def test_wiki_ignore(self) -> None:
        r = Repo()
        r.write("docs/restricted/x.md", "secret-free\n")
        r.commit()
        self.assertEqual(self.kinds(r), [(".openwikiignore", 0, "wiki-ignore")])
        for entry in ("docs/restricted", "/docs/restricted/**", "docs/"):
            r.write(".openwikiignore", entry + "\n")
            self.assertEqual(self.kinds(r), [], entry)

    def test_outside_images_but_not_badges_or_relative(self) -> None:
        r = Repo()
        r.write("README.md", "\n".join([
            "![ci](https://github.com/psd401/x/actions/workflows/ci.yml/badge.svg)",
            "![l](https://img.shields.io/badge/license-MIT-blue)",
            "![shot](./docs/img/shot.png)",
            "![shot](https://i.imgur.com/abc.png)",
            '<img src="https://example.com/a.png" width=10>',
            "[link, not image](https://example.com/a.png)",
        ]) + "\n")
        r.write("notes.txt", "![x](https://example.com/a.png)\n")
        r.commit()
        self.assertEqual(self.kinds(r), [("README.md", 4, "image"), ("README.md", 5, "image")])

    def test_a_version_with_a_build_suffix_is_not_an_address(self) -> None:
        r = Repo()
        r.write("ok.md", "runs 10.9.8.7_65432 today\nimage 10.9.8.7_65432.\n'172.16.5.4_1001', (192.168.3.2_77)\n")
        r.write("bad.md", "10.9.8.7_backup\n10.9.8.7_2026-01-01\n10.9.8.7_20260101.cfg\n10.9.8.7_65432 and 10.9.8.7\n"
                          "10.9.8.7_\n10.9.8.7_65432x\n")
        r.commit()
        self.assertEqual(sorted(self.kinds(r)), [("bad.md", n, "restricted") for n in range(1, 7)])

    def test_parts_name_what_each_line_holds(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR}\n{MAC}\nssh core1.net.example.org\n{ADDR} {MAC} core1.net.example.org\nfd12:3456::1\n")
        r.commit()
        parts: dict[tuple[str, int], list[str]] = {}
        found = db.findings(r.path, ["example.org"], parts=parts)
        self.assertEqual(parts, {("a.md", 1): ["address"], ("a.md", 2): ["mac"], ("a.md", 3): ["hostname"],
                                 ("a.md", 4): ["address", "mac", "hostname"], ("a.md", 5): ["address"]})
        self.assertEqual(sorted(parts), sorted((f, n) for f, n, kind in found if kind == "restricted"))

    def test_binary_and_untracked_files_skipped(self) -> None:
        r = Repo()
        r.write("blob.bin", "x\0" + ADDR)
        r.commit()
        r.write("untracked.md", ADDR)
        self.assertEqual(self.kinds(r), [])


class PullRequestMode(unittest.TestCase):
    def test_only_added_lines_fail(self) -> None:
        r = Repo()
        r.write("old.md", f"{ADDR}\n")
        r.write("b.md", "line one\n")
        base = r.commit()
        r.write("b.md", f"line one\n![x](https://example.com/a.png)\n{MAC}\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=b.md,line=2::", out)
        self.assertIn("::error file=b.md,line=3::", out)
        self.assertIn("::warning file=old.md,line=1::", out)
        self.assertIn("docs boundary: 2 failing, 1 existing", out)

    def test_existing_findings_do_not_fail(self) -> None:
        r = Repo()
        r.write("old.md", f"{ADDR}\n")
        base = r.commit()
        r.write("new.md", "clean\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 0, out)

    def test_wiki_ignore_always_fails_with_base(self) -> None:
        r = Repo()
        r.write("docs/restricted/x.md", "x\n")
        base = r.commit()
        r.write("y.md", "y\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=.openwikiignore::", out)

    def test_report_mode_never_fails(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR}\n")
        r.commit()
        code, out = r.run()
        self.assertEqual(code, 0, out)
        self.assertIn("::warning file=a.md,line=1::", out)

    def test_no_value_is_printed(self) -> None:
        r = Repo()
        r.write("a.md", f"{ADDR} {MAC}\n![x](https://secret.example.com/p.png)\n")
        base = r.commit()
        r.write("a.md", f"{ADDR} {MAC}\n![x](https://secret.example.com/p.png)\n{ADDR}\n")
        r.commit()
        for args in ((), ("--base", base), ("--domain", "example.com")):
            _, out = r.run(*args)
            for value in (ADDR, MAC, "secret.example.com", "10.20"):
                self.assertNotIn(value, out, (args, value))


class ListEntries(unittest.TestCase):
    """Every restricted finding names what it found and the restricted list entry that names its kind."""

    def test_every_part_has_an_entry_and_a_pattern(self) -> None:
        self.assertEqual(sorted(db.ENTRIES), ["address", "hostname", "mac"])
        hosts = [db.re.compile(r"[\w-]+\.example\.org")]
        line = f"{ADDR} {MAC} core1.example.org"
        self.assertEqual(sorted(db.restricted_parts(line, hosts)), sorted(db.ENTRIES))
        for what, entry in db.ENTRIES.values():
            self.assertTrue(what and entry)

    def test_a_finding_cites_its_entry_and_prints_no_value(self) -> None:
        r = Repo()
        r.write("old.md", f"{MAC}\n")
        base = r.commit()
        r.write("new.md", f"{ADDR}\nssh core1.net.example.org\n")
        r.commit()
        code, out = r.run("--base", base, "--domain", "example.org")
        self.assertEqual(code, 1, out)
        self.assertIn('::error file=new.md,line=1::restricted network detail outside docs/restricted/: '
                      'a private IP address (restricted list entry "IP addresses");', out)
        self.assertIn('::error file=new.md,line=2::restricted network detail outside docs/restricted/: '
                      'a hostname in an internal domain (restricted list entry "hostnames");', out)
        self.assertIn('::warning file=old.md,line=1::restricted network detail outside docs/restricted/: '
                      'a MAC address (restricted list entry "device inventories with MAC addresses");', out)
        for value in (ADDR, MAC, "core1", "example.org"):
            self.assertNotIn(value, out, value)

    def test_a_kind_the_list_does_not_name_is_not_a_finding(self) -> None:
        r = Repo()
        r.write("a.md", "serial CN12AB34CD, VLAN 120, access-list GUEST-IN, object HQ-printers, site HQ,\n"
                        "model 6300M, firmware 10.13.1010\n")
        r.commit()
        self.assertEqual(db.findings(r.path, ["example.org"]), [])


ACCOUNT = "210987654321"
GUID = "1b2c3d4e-5f60-4718-892a-0b1c2d3e4f50"


class CloudIds(unittest.TestCase):
    """--cloud-ids: reported, never failing, no path exempt (not enforced yet)."""

    def test_off_by_default(self) -> None:
        r = Repo()
        r.write("a.md", f"arn:aws:iam::{ACCOUNT}:role/x\n")
        r.commit()
        self.assertEqual(db.findings(r.path, []), [])

    def test_shapes_found_everywhere_and_examples_skipped(self) -> None:
        r = Repo()
        r.write("a.md", f"arn:aws:iam::{ACCOUNT}:role/x\n"
                        f"{ACCOUNT}.dkr.ecr.us-west-2.amazonaws.com/app\n"
                        f"aws_account_id = \"{ACCOUNT}\"\n"
                        "projects/482910573920/locations/us\n"
                        f"tenant_id: {GUID}\n"
                        f"/subscriptions/{GUID}/resourceGroups/rg\n"
                        f"https://login.microsoftonline.com/{GUID}/v2.0\n")
        r.write("main.tf", f'role = "arn:aws:iam::{ACCOUNT}:role/x"  # docs-boundary: allow\n')
        r.write("docs/restricted/ids.md", f"arn:aws:s3::{ACCOUNT}:x\n")
        r.write(".openwikiignore", "docs/restricted/\n")
        r.write("ok.md", "arn:aws:iam::123456789012:role/x\narn:aws:s3:::bucket/key\n"
                         "tenant_id: 00000000-0000-0000-0000-000000000000\n"
                         f"a request id {GUID} and a count of 210987654321 rows\n"
                         "projects/my-project/locations/us\n")
        r.commit()
        self.assertEqual(sorted(db.findings(r.path, [], cloud_ids=True)),
                         [("a.md", n, "cloud-id") for n in range(1, 8)]
                         + [("docs/restricted/ids.md", 1, "cloud-id"), ("main.tf", 1, "cloud-id")])

    def test_never_fails_and_prints_no_value(self) -> None:
        r = Repo()
        r.write("a.md", "x\n")
        base = r.commit()
        r.write("a.md", f"x\narn:aws:iam::{ACCOUNT}:role/x\ntenant_id: {GUID}\n")
        r.commit()
        code, out = r.run("--base", base, "--cloud-ids")
        self.assertEqual(code, 0, out)
        self.assertIn("::warning file=a.md,line=2::", out)
        self.assertIn("cloud-id 2", out)
        for value in (ACCOUNT, GUID):
            self.assertNotIn(value, out)



class NonUtf8Diff(unittest.TestCase):
    def test_a_diff_with_a_non_utf8_line_is_still_checked(self) -> None:
        r = Repo()
        (r.path / "capture.txt").write_bytes(b"serial noise \xcd\xd1\n")
        base = r.commit()
        r.write("capture.txt", f"serial noise\nlink up {ADDR}\n")
        r.commit()
        code, out = r.run("--base", base)
        self.assertEqual(code, 1, out)
        self.assertIn("::error file=capture.txt,line=2::", out)
        self.assertNotIn(ADDR, out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
