# ABOUTME: The security-scan docs check: restricted network detail stays in docs/restricted/, and Markdown images live in the repo.
# ABOUTME: psd-dev-standards standards/22 rule 3 and rule 16 / Part E (CIO decision 2026-11-25). Stdlib only; never prints a matched value.
"""Docs boundary check.

Usage: python3 -I docs_boundary.py REPO [--base SHA] [--domain DOMAIN]... [--cloud-ids]

Reads every file git tracks in REPO and reports:

  restricted  a private IPv4 address (RFC 1918), a private or link-local
              IPv6 address, a MAC address, or a hostname in a --domain, in any
              text file outside docs/restricted/ (standards/22 Part E: restricted
              detail lives in docs/restricted/ and nowhere else; tests and
              fixtures use made-up values such as RFC 5737 192.0.2.0/24).
              Each finding says which of these it found and names the entry
              of Part E's restricted list it falls under (ENTRIES below); a
              kind of value the list does not name is not a finding.
              A dotted number followed by an underscore and a build number
              (a firmware version such as 10.9.8.7_65432) is not an address.
              The RFC 7042 documentation MACs (00:00:5E:00:53:xx and
              01:00:5E:90:10:xx) are the made-up MACs to use and are not
              findings; every other MAC is, a randomized one included
  wiki-ignore docs/restricted/ exists but .openwikiignore doesn't list it
  image       a Markdown image whose source is an outside URL (standards/22
              rule 3: an image lives with the document that uses it). Status
              badges (img.shields.io, badgen.net, .../badge.svg) are exempt.
  cloud-id    only with --cloud-ids, for a public repo: an AWS account number,
              a Google Cloud project number, or an Azure or Entra tenant or
              subscription id, recognised by its shape (an ARN, a registry or
              sign-in host, a resource path, or a named setting). No path is
              exempt, Terraform and docs/restricted/ included, and the allow
              marker does not apply (standards/22 Part E: a public repo
              carries none). The vendors' documentation examples are skipped.
              NOT ENFORCED YET: a cloud-id finding is always a warning and
              never fails a run; no workflow passes --cloud-ids.

With --base, only findings on lines added since BASE fail (exit 1): a pull
request can't add restricted detail or an outside image, and a repo isn't
failed for what it held before this check existed. Findings elsewhere are
printed as warnings with a count. The wiki-ignore finding always fails, since
the fix is one line. Without --base every finding is a warning (exit 0).

Not checked for restricted detail: Terraform and HCL files (*.tf, *.tf.json,
*.tfvars, *.hcl), which standards/22 rule 20 says hold a system's intended
configuration, CIDR blocks included; and any line carrying the marker
`docs-boundary: allow` (for a test of a redactor that must see a private
range). The marker is visible in review, so every use is a reviewed choice.

A finding names the file, line and kind, never the value.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

RESTRICTED_DIR = "docs/restricted/"
WIKI_IGNORE = ".openwikiignore"
MARKDOWN = (".md", ".markdown", ".mdx")
MAX_BYTES = 1_000_000
MAX_WARNINGS = 20
IAC = (".tf", ".tf.json", ".tfvars", ".hcl")
ALLOW = "docs-boundary: allow"
# .openwikiignore lines that cover docs/restricted/ (the folder itself or all of docs/).
IGNORE_ENTRIES = {f"{d}{s}" for d in ("docs/restricted", "docs") for s in ("", "/", "/*", "/**")}

# The same patterns as psd401/netchange's boundary check (netchange_profile.py).
# The last lookahead leaves out a firmware version with a build suffix (10.9.8.7_65432): the build number
# ends the token. An address glued to anything else (10.9.8.7_backup, 10.9.8.7_20260101.cfg) is still matched.
PRIVATE_V4 = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}(?![\d.]*\d)"
    r"(?!_\d+(?![\w-]|\.\w))")
PRIVATE_V6 = re.compile(
    r"(?<![0-9A-Fa-f:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):(?:[0-9a-f]*:)+[0-9a-f]*(?![0-9A-Fa-f:])",
    re.IGNORECASE)
MAC_DOTTED = re.compile(r"(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])")
MAC = re.compile(r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
# RFC 7042 section 2.1.2: MAC addresses reserved for documentation, unicast and multicast.
# They identify no device, so they are the made-up values a test or fixture should use.
DOC_MAC_PREFIXES = ("00005e0053", "01005e9010")

# What the restricted finding can hold: what the check calls it, and the entry of the restricted list in
# psd-dev-standards standards/22 Part E ("PSD restricted list (rule 9)") that names its kind. The list is
# closed: a pattern is added to this check only together with the entry that names what it finds, and a
# value whose kind no entry names (a serial number, a bare VLAN id, the name of an ACL or object, a site
# code, a model, a firmware version) is not a finding.
ENTRIES = {
    "address": ("a private IP address", "IP addresses"),
    "mac": ("a MAC address", "device inventories with MAC addresses"),
    "hostname": ("a hostname in an internal domain", "hostnames"),
}

MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)")
HTML_IMAGE = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.IGNORECASE)
BADGE = re.compile(r"^https?://(?:img\.shields\.io|badgen\.net|[^/]+/[^?#]*badge[^/?#]*\.svg)", re.IGNORECASE)

# Cloud ids by shape (--cloud-ids). Group 1 is the id. A bare 12-digit number or GUID is not
# matched: without its context it is as likely a count or a request id.
_GUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
CLOUD_IDS = [re.compile(p, re.IGNORECASE) for p in (
    r"\barn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12}):",
    r"(?<!\d)(\d{12})\.(?:dkr\.ecr|signin\.aws)\b",
    r"account[_ -]?(?:id|number)\W{0,6}(\d{12})(?!\d)",
    r"\bprojects/(\d{6,})\b",
    r"project[_ -]?number\W{0,6}(\d{6,})(?!\d)",
    r"(?:tenant|subscription|directory)[_ -]?(?:id)?\W{0,8}(" + _GUID + r")",
    r"(?:/subscriptions/|/tenants/|login\.microsoftonline\.com/)(" + _GUID + r")",
)]
# Ids the vendors publish for documentation.
CLOUD_ID_EXAMPLES = {"123456789012", "111122223333", "444455556666", "000000000000",
                     "00000000-0000-0000-0000-000000000000"}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True, errors="replace").stdout


def tracked(repo: Path) -> list[str]:
    return [p for p in git(repo, "ls-files", "-z").split("\0") if p]


def added_lines(repo: Path, base: str) -> dict[str, set[int]]:
    """File -> line numbers added since base (merge-base diff, renames followed)."""
    out: dict[str, set[int]] = {}
    current = None
    for line in git(repo, "diff", "--unified=0", "--no-color", "-M", f"{base}...HEAD").splitlines():
        if line.startswith("+++ "):
            path = line[4:]
            current = path[2:] if path.startswith("b/") else None
            if current is not None:
                out.setdefault(current, set())
        elif line.startswith("@@") and current is not None:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, count = int(m.group(1)), int(m.group(2) or "1")
            out[current].update(range(start, start + count))
    return out


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_BYTES or b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def wiki_ignores_restricted(repo: Path) -> bool:
    f = repo / WIKI_IGNORE
    if not f.is_file():
        return False
    for raw in f.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = raw.strip().lstrip("/")
        if entry in IGNORE_ENTRIES:
            return True
    return False


def has_real_mac(line: str) -> bool:
    """True when the line holds a MAC address outside the documentation ranges."""
    for pattern in (MAC, MAC_DOTTED):
        for m in pattern.finditer(line):
            digits = re.sub(r"[^0-9a-f]", "", m.group(0).lower())
            if not digits.startswith(DOC_MAC_PREFIXES):
                return True
    return False


def restricted_parts(line: str, hosts: list[re.Pattern[str]]) -> list[str]:
    """The ENTRIES keys of what the line holds; empty when it holds no restricted detail."""
    parts = []
    if PRIVATE_V4.search(line) or PRIVATE_V6.search(line):
        parts.append("address")
    if has_real_mac(line):
        parts.append("mac")
    if any(h.search(line) for h in hosts):
        parts.append("hostname")
    return parts


def has_cloud_id(line: str) -> bool:
    return any(m.group(1).lower() not in CLOUD_ID_EXAMPLES for p in CLOUD_IDS for m in p.finditer(line))


def findings(repo: Path, domains: list[str], cloud_ids: bool = False,
             parts: dict[tuple[str, int], list[str]] | None = None) -> list[tuple[str, int, str]]:
    """(file, line, kind) for every finding; line 0 for a whole-repo finding.

    When `parts` is given it is filled with (file, line) -> the ENTRIES keys found on each restricted line.
    """
    hosts = [re.compile(r"(?<![@\w.-])[\w-]+(?:\.[\w-]+)*\." + re.escape(d) + r"\b", re.IGNORECASE)
             for d in domains]
    out: list[tuple[str, int, str]] = []
    files = tracked(repo)
    if any(p.startswith(RESTRICTED_DIR) for p in files) and not wiki_ignores_restricted(repo):
        out.append((WIKI_IGNORE, 0, "wiki-ignore"))
    for rel in files:
        text = read_text(repo / rel)
        if text is None:
            continue
        restricted = rel.startswith(RESTRICTED_DIR) or rel.lower().endswith(IAC)
        markdown = rel.lower().endswith(MARKDOWN)
        for n, line in enumerate(text.splitlines(), 1):
            found = restricted_parts(line, hosts) if not restricted and ALLOW not in line else []
            if found:
                out.append((rel, n, "restricted"))
                if parts is not None:
                    parts[(rel, n)] = found
            if markdown:
                for url in MD_IMAGE.findall(line) + HTML_IMAGE.findall(line):
                    if not BADGE.match(url):
                        out.append((rel, n, "image"))
                        break
            if cloud_ids and has_cloud_id(line):
                out.append((rel, n, "cloud-id"))
    return out


RESTRICTED_FIX = ("move it there or use a made-up value such as 192.0.2.10 or the documentation MAC "
                  "00:00:5E:00:53:01 (standards/22 Part E)")
MESSAGE = {
    "restricted": "restricted network detail (private address, MAC or internal hostname) outside docs/restricted/; "
                  + RESTRICTED_FIX,
    "wiki-ignore": "docs/restricted/ exists but .openwikiignore doesn't list it (standards/22 Part E)",
    "image": "Markdown image from an outside URL; commit the image next to the document "
             "and use a relative path (standards/22 rule 3)",
    "cloud-id": "cloud account, project, tenant or subscription id; a public repo carries none "
                "(standards/22 Part E)",
}


def message(kind: str, found: list[str] | None) -> str:
    """The text of one finding. A restricted finding names what was found and its restricted list entry."""
    if kind != "restricted" or not found:
        return MESSAGE[kind]
    what = "; ".join(f'{ENTRIES[p][0]} (restricted list entry "{ENTRIES[p][1]}")' for p in found)
    return f"restricted network detail outside docs/restricted/: {what}; {RESTRICTED_FIX}"


def main(argv: list[str]) -> int:
    args = list(argv)
    if not args:
        print(__doc__.split("\n\n")[1])
        return 2
    repo, base, domains, cloud_ids = Path(args.pop(0)), None, [], False
    while args:
        flag = args.pop(0)
        if flag == "--base" and args:
            base = args.pop(0)
        elif flag == "--domain" and args:
            domains.append(args.pop(0))
        elif flag == "--cloud-ids":
            cloud_ids = True
        else:
            print(f"unknown argument: {flag}")
            return 2
    parts: dict[tuple[str, int], list[str]] = {}
    found = findings(repo, domains, cloud_ids, parts)
    added = added_lines(repo, base) if base else {}
    failing = [f for f in found if base and f[2] != "cloud-id"
               and (f[2] == "wiki-ignore" or f[1] in added.get(f[0], ()))]
    rest = [f for f in found if f not in failing]
    for rel, n, kind in failing:
        loc = f"file={rel}" + (f",line={n}" if n else "")
        print(f"::error {loc}::{message(kind, parts.get((rel, n)))}")
    for rel, n, kind in rest[:MAX_WARNINGS]:
        loc = f"file={rel}" + (f",line={n}" if n else "")
        why = "not enforced yet" if kind == "cloud-id" else "already in the repo"
        print(f"::warning {loc}::{message(kind, parts.get((rel, n)))} ({why}; not failing this run)")
    counts = {k: sum(1 for f in found if f[2] == k) for k in MESSAGE}
    print(f"docs boundary: {len(failing)} failing, {len(rest)} existing "
          f"(restricted {counts['restricted']}, image {counts['image']}, wiki-ignore {counts['wiki-ignore']}"
          + (f", cloud-id {counts['cloud-id']}" if cloud_ids else "") + ")")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
