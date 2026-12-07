#!/usr/bin/env python3
"""Verify installed Homebrew kegs against the bottles they were poured from.

usage: brew-verify.py [--deps] WORKDIR FORMULA [FORMULA...]

For each formula (and, with --deps, every installed runtime dependency of
the set):

  1. Read the bottle digest the keg was poured from. Homebrew's install-time
     SBOM (<keg>/sbom.spdx.json) records the exact ghcr.io blob it downloaded.
     Fallbacks: the `bottle do` block of the install-time formula copy in
     <keg>/.brew/<name>.rb (non-API installs), then the OCI manifest for the
     version on the platform the receipt's built_on.os_version names. Only
     the fallbacks can be fooled by a bottle rebuilt under the same version.
  2. Locate the bottle tarball in Homebrew's download cache, or fetch that
     exact blob from ghcr.io by digest, and verify its SHA-256.
  3. Extract it under WORKDIR and compare every file against the Cellar.

Homebrew legitimately changes three kinds of file when pouring a bottle:
  * text files listed in the receipt's changed_files (placeholder paths);
  * Mach-O binaries whose load commands carried @@HOMEBREW_PREFIX@@ style
    placeholders, which are patched and then ad-hoc re-signed; for these the
    code body (after the load commands, before the signature blob) is
    compared slice by slice and must be identical;
  * the bookkeeping files INSTALL_RECEIPT.json, sbom.spdx.json and
    .brew/<name>.rb, which are written at install time, not unpacked.
Anything else that differs, is missing, or is extra is a real difference.

Exit status is 0 only if every keg verified. A keg built from source cannot
be verified and is reported loudly without failing the run. The digest used
comes from the keg itself, so a tampered keg could only point at another
genuine Homebrew bottle, never at arbitrary content.
"""
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

PREFIX = subprocess.check_output(["brew", "--prefix"], text=True).strip()
CELLAR = f"{PREFIX}/Cellar"
CACHE = os.path.expanduser("~/Library/Caches/Homebrew/downloads")
INSTALL_TIME_FILES = {"INSTALL_RECEIPT.json", "sbom.spdx.json"}
ACCEPT = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json"
TAGS = ("arm64_golden_gate", "arm64_tahoe", "arm64_sequoia", "arm64_sonoma", "arm64_ventura")
MAJOR_TO_TAG = {27: "arm64_golden_gate", 26: "arm64_tahoe", 15: "arm64_sequoia", 14: "arm64_sonoma", 13: "arm64_ventura"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve(formula):
    """Alias or name -> (real name, installed version)."""
    out = subprocess.check_output(["brew", "list", "--versions", formula], text=True).split()
    if len(out) < 2:
        raise RuntimeError("not installed")
    return out[0], out[1]


def os_tag(os_ver):
    m = re.match(r"macOS (\d+)", os_ver or "")
    return MAJOR_TO_TAG.get(int(m.group(1))) if m else None


def ghcr_repo(name):
    return name.replace("@", "/")        # icu4c@79 lives at ghcr.io/homebrew/core/icu4c/79


def ghcr_token(name):
    url = f"https://ghcr.io/token?scope=repository:homebrew/core/{ghcr_repo(name)}:pull"
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)["token"]


def ghcr_get(name, path, accept, token, dest=None):
    req = urllib.request.Request(f"https://ghcr.io/v2/homebrew/core/{ghcr_repo(name)}/{path}",
                                 headers={"Authorization": f"Bearer {token}", "Accept": accept})
    with urllib.request.urlopen(req, timeout=900) as r:
        if dest:
            with open(dest, "wb") as f:
                for chunk in iter(lambda: r.read(1 << 20), b""):
                    f.write(chunk)
            return dest
        return json.load(r)


def digest_from_sbom(keg, name, receipt):
    """(tag, digest, None) from the SBOM Homebrew writes at install time, which records
    the exact ghcr.io blob it downloaded for this keg; None if absent."""
    p = f"{keg}/sbom.spdx.json"
    if not os.path.isfile(p):
        return None
    try:
        j = json.load(open(p))
    except ValueError:
        return None
    for pkg in j.get("packages", []):
        m = re.search(r"ghcr\.io/v2/homebrew/core/(.+?)/blobs/sha256:([0-9a-f]{64})", pkg.get("downloadLocation", ""))
        if m and pkg.get("name") == name and m.group(1) == ghcr_repo(name):
            return os_tag((receipt.get("built_on") or {}).get("os_version")) or "unknown", m.group(2), None
    return None


def digest_from_formula_copy(keg, name, receipt):
    """(tag, digest, rebuild) from the install-time formula copy, or None."""
    rb_path = f"{keg}/.brew/{name}.rb"
    if not os.path.isfile(rb_path):
        return None
    rb = open(rb_path, encoding="utf-8", errors="replace").read()
    m = re.search(r"^  bottle do\n(.*?)^  end", rb, re.S | re.M)
    if not m:
        return None
    block = m.group(1)
    r = re.search(r"\brebuild (\d+)", block)
    rebuild = int(r.group(1)) if r else 0
    shas = dict(re.findall(r'(\w+):\s+"([0-9a-f]{64})"', block))
    tag = os_tag((receipt.get("built_on") or {}).get("os_version"))
    if tag and tag in shas:
        return tag, shas[tag], rebuild
    for t in TAGS:                      # receipt platform missing or unbottled: best available
        if t in shas:
            return t, shas[t], rebuild
    return None


def digest_from_manifest(name, version, receipt):
    """Fallback: (tag, digest, None) from the OCI manifest for this version."""
    hits = glob.glob(f"{CACHE}/*--{name}-{version}.bottle_manifest.json")
    if hits:
        doc = json.load(open(hits[0]))
    else:
        tok = ghcr_token(name)
        doc, last = None, None
        for ref in [version] + [f"{version}.{t}" for t in TAGS]:
            try:
                doc = ghcr_get(name, f"manifests/{ref}", ACCEPT, tok)
                break
            except urllib.error.HTTPError as e:
                last = e
        if doc is None:
            raise RuntimeError(f"ghcr manifest lookup failed: {last}")
    prefer = list(TAGS)
    want = os_tag((receipt.get("built_on") or {}).get("os_version"))
    if want:
        prefer = [want] + [t for t in TAGS if t != want]
    if "manifests" in doc:
        for tag in prefer:
            for e in doc["manifests"]:
                a = e.get("annotations", {})
                if a.get("org.opencontainers.image.ref.name") == f"{version}.{tag}":
                    return tag, a["sh.brew.bottle.digest"], None
        raise RuntimeError("no bottle for this machine's platform tags")
    for a in [doc.get("annotations", {})] + [l.get("annotations", {}) for l in doc.get("layers", [])]:
        if "sh.brew.bottle.digest" in a:
            return a.get("org.opencontainers.image.ref.name", "?").split(".")[-1], a["sh.brew.bottle.digest"], None
    raise RuntimeError("manifest carries no sh.brew.bottle.digest")


def find_tarball(work, name, version, tag, digest):
    for p in glob.glob(f"{CACHE}/*--{name}--{version}.*.bottle*.tar.gz"):
        if sha256_file(p) == digest:
            return p, "cache"
    dest = os.path.join(work, f"{name}--{version}.{tag}.{digest[:12]}.bottle.tar.gz")
    if not os.path.exists(dest) or sha256_file(dest) != digest:
        ghcr_get(name, f"blobs/sha256:{digest}", "application/octet-stream", ghcr_token(name), dest=dest)
    return dest, "ghcr"


def prune(work, name, version, digest):
    """Drop extracted trees and downloads that belong to other versions or other bottles of this formula."""
    keep_dir, keep_tar = f"x-{name}-{version}-{digest[:12]}", f"{name}--{version}."
    for p in glob.glob(os.path.join(work, f"x-{name}-*")) + glob.glob(os.path.join(work, f"{name}--*.bottle.tar.gz")):
        base = os.path.basename(p)
        if base == keep_dir or (base.startswith(keep_tar) and digest[:12] in base):
            continue
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)


def walk(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for n in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, root)
            if os.path.islink(p):
                out[rel] = ("link", os.readlink(p))
            elif os.path.isfile(p):
                out[rel] = ("file", sha256_file(p))
    return out


def thin_parts(d):
    if len(d) < 32 or struct.unpack("<I", d[:4])[0] != 0xFEEDFACF:
        return None
    ncmds, sizeofcmds = struct.unpack("<II", d[16:24])
    off, sig = 32, None
    for _ in range(ncmds):
        cmd, size = struct.unpack("<II", d[off:off + 8])
        if cmd == 0x1D:
            sig = struct.unpack("<II", d[off + 8:off + 16])
        off += size
    return 32 + sizeofcmds, sig


def fat_slices(d):
    if len(d) < 8 or struct.unpack(">I", d[:4])[0] != 0xCAFEBABE:
        return None
    n = struct.unpack(">I", d[4:8])[0]
    out, off = [], 8
    for _ in range(n):
        cputype, _sub, offset, size, _align = struct.unpack(">IIIII", d[off:off + 20])
        out.append((cputype, offset, size))
        off += 20
    return out


def compare_thin(db, dc):
    pb, pc = thin_parts(db), thin_parts(dc)
    if pb is None or pc is None:
        return "not Mach-O"
    (eb, sb), (ec, sc) = pb, pc
    if len(db) != len(dc) or sb is None or sc is None or sb != sc:
        return "LAYOUT DIFFERS"
    start = max(eb, ec)
    shorter = db if eb < ec else dc            # only the shorter header has a gap, and it must be zero padding
    pad_ok = shorter[min(eb, ec):start].strip(b"\0") == b""
    body_same = db[start:sb[0]] == dc[start:sc[0]]
    return "ok" if (body_same and pad_ok) else f"CODE BODY DIFFERS (body_same={body_same} pad_ok={pad_ok})"


def load_paths(path):
    out = subprocess.check_output(["otool", "-l", path], text=True)
    keep = [l.strip() for l in out.splitlines() if l.strip().startswith(("name ", "path "))]
    return [k.replace("@@HOMEBREW_PREFIX@@", PREFIX).replace("@@HOMEBREW_CELLAR@@", CELLAR) for k in keep]


def classify_macho(bottle_path, cellar_path):
    with open(bottle_path, "rb") as f:
        db = f.read()
    with open(cellar_path, "rb") as f:
        dc = f.read()
    fb, fc = fat_slices(db), fat_slices(dc)
    if fb or fc:
        if fb != fc:
            return "UNIVERSAL BINARY LAYOUT DIFFERS"
        verdicts = [compare_thin(db[o:o + s], dc[o:o + s]) for (_, o, s) in fb]
        kind = f"universal, {len(fb)} slices"
    else:
        verdicts, kind = [compare_thin(db, dc)], "thin"
    if any(v == "not Mach-O" for v in verdicts):
        return "not a Mach-O (plain file differs)"
    if any(v == "LAYOUT DIFFERS" for v in verdicts):
        return f"MACH-O LAYOUT DIFFERS (size or signature placement; {kind})"
    paths_same = load_paths(bottle_path) == load_paths(cellar_path)
    if all(v == "ok" for v in verdicts) and paths_same:
        return f"patched paths + re-signed, code body identical ({kind})"
    return f"CODE BODY DIFFERS ({kind}: {verdicts}; load_paths_equivalent={paths_same})"


def check(work, requested):
    name, version = resolve(requested)
    keg = f"{CELLAR}/{name}/{version}"
    receipt = json.load(open(f"{keg}/INSTALL_RECEIPT.json"))
    if not receipt.get("poured_from_bottle"):
        print(f"--- {name} {version}: SKIPPED, built from source, nothing published to compare against")
        return "SKIPPED"
    install_time = INSTALL_TIME_FILES | {f".brew/{name}.rb"}
    expected = set(receipt.get("changed_files") or []) | install_time

    src, how = digest_from_sbom(keg, name, receipt), "install-time SBOM"
    if src is None:
        src, how = digest_from_formula_copy(keg, name, receipt), "install-time formula"
    if src is None:
        src, how = digest_from_manifest(name, version, receipt), "manifest"
    tag, digest, rebuild = src
    prune(work, name, version, digest)
    tarball, tsrc = find_tarball(work, name, version, tag, digest)
    if sha256_file(tarball) != digest:
        print(f"=== {name} {version} [{tag}]: ATTENTION bottle tarball does not match digest {digest[:12]}")
        return "ATTENTION"

    extract = os.path.join(work, f"x-{name}-{version}-{digest[:12]}")
    bottle_keg = os.path.join(extract, name, version)
    if not os.path.isdir(bottle_keg):
        os.makedirs(extract, exist_ok=True)
        with tarfile.open(tarball, "r:gz") as t:
            t.extractall(extract, filter="tar")

    b, c = walk(bottle_keg), walk(keg)
    missing = sorted(set(b) - set(c))
    extra = sorted(set(c) - set(b) - install_time)
    differ = sorted(k for k in set(b) & set(c) if b[k] != c[k])
    rewritten = [k for k in differ if k in expected]
    benign, real = [], []
    for k in differ:
        if k in expected:
            continue
        if b[k][0] == "file" and c[k][0] == "file":
            verdict = classify_macho(os.path.join(bottle_keg, k), os.path.join(keg, k))
        else:
            verdict = f"symlink target differs: {b[k][1]} vs {c[k][1]}"
        (benign if verdict.startswith("patched paths") else real).append((k, verdict))

    rb = f" rebuild {rebuild}" if rebuild else ""
    if not (missing or extra or real):
        print(f"ok  {name} {version} [{tag}{rb}, digest via {how}, bottle via {tsrc}] {len(b)} files: "
              f"{len(b) - len(differ)} identical, {len(rewritten)} rewritten at install, {len(benign)} re-signed with identical code")
        return "OK"
    print(f"=== {name} {version} [{tag}{rb}, digest via {how}]: ATTENTION")
    for k, v in real[:20]:
        print(f"      REAL difference: {k}: {v}")
    for k in missing[:10]:
        print(f"      missing from Cellar: {k}")
    for k in extra[:10]:
        print(f"      extra in Cellar: {k}")
    return "ATTENTION"


def main(argv):
    with_deps = "--deps" in argv
    args = [a for a in argv if a != "--deps"]
    if len(args) < 2:
        print(__doc__)
        return 2
    work, formulas = args[0], args[1:]
    os.makedirs(work, exist_ok=True)
    if with_deps:
        deps = subprocess.check_output(["brew", "deps", "--union", "--installed"] + formulas, text=True).split()
        formulas = formulas + [d for d in deps if d not in formulas]
    results = {}
    for f in formulas:
        try:
            results[f] = check(work, f)
        except Exception as e:
            print(f"=== {f}: ERROR {type(e).__name__}: {e}")
            results[f] = "ERROR"
        sys.stdout.flush()
    counts = {s: sum(1 for v in results.values() if v == s) for s in ("OK", "SKIPPED", "ATTENTION", "ERROR")}
    print("=== SUMMARY: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    bad = [f for f, s in results.items() if s in ("ATTENTION", "ERROR")]
    if bad:
        print("=== FAILED: " + ", ".join(bad))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
