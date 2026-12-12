"""scan.py: assess an image tar against the GPOS SRG profile.

  python3 scan.py <datastream> <rules.yaml> <image.tar> <name> <out dir> [allowed check ...]

For each platform in the tar (an OCI layout or a Docker archive), unpacks
the layers in order into a scratch root, applying whiteouts; writes the
image's user and environment to /.temper-scan/{user,env} in that copy, as
OpenSCAP cannot read an image's config; and evaluates the profile against
it (OSCAP_PROBE_ROOT). Writes <name>-<arch>.xml (XCCDF results) and .html
(report) to the out dir.

A requirement whose result is fail, error or unknown fails the scan unless
its check is in the allowed list (scripts/check-stig.sh passes the
exceptions: fips-provider outside the -fips images, no-shell in the shell
tier). Exits 1 on a failure.

Runs as root in the scanner image: the probes chroot into the scratch root,
and unpacking keeps the files' owners and modes. Results are chowned to
HOST_UID:HOST_GID when set.
"""
import collections
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

X12 = "http://checklists.nist.gov/xccdf/1.2"
PROFILE = "xccdf_io.github.malisec.temper_profile_gpos"
BAD = {"fail", "error", "unknown"}
SCRATCH = Path("/scan")


def fail(msg):
    sys.exit(f"scan.py: {msg}")


class Image:
    def __init__(self, path):
        self.tar = tarfile.open(path)
        self.names = set(self.tar.getnames())

    def blob(self, digest):
        hexd = digest.split(":", 1)[1]
        for n in (f"blobs/sha256/{hexd}", f"sha256:{hexd}", f"{hexd}.tar.gz"):
            if n in self.names:
                return self.tar.extractfile(n).read()
        fail(f"blob {digest} not in the tar")

    def manifests(self):
        """Yield (arch, config, layer digests) for each platform."""
        index = json.load(self.tar.extractfile("index.json"))
        todo = list(index["manifests"])
        while todo:
            m = todo.pop(0)
            doc = json.loads(self.blob(m["digest"]))
            if "manifests" in doc:
                todo.extend(doc["manifests"])
                continue
            if m.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
                continue
            config = json.loads(self.blob(doc["config"]["digest"]))
            yield config.get("architecture", "unknown"), config, [l["digest"] for l in doc["layers"]]


def inside(root, path):
    """The path's parent, with symlinks resolved within root, must stay in root."""
    parent = Path(os.path.realpath(root / path.parent))
    return parent == root or root in parent.parents


def unpack(img, layers, root):
    """Apply the layers in order, as a container runtime would."""
    root.mkdir(parents=True)
    root = Path(os.path.realpath(root))
    for digest in layers:
        with tarfile.open(fileobj=io.BytesIO(img.blob(digest)), mode="r:*") as layer:
            for m in layer:
                rel = Path(os.path.normpath(m.name.lstrip("/")))
                if rel.is_absolute() or ".." in rel.parts:
                    fail(f"layer {digest}: unsafe path {m.name!r}")
                if rel == Path("."):
                    continue
                if not inside(root, rel):
                    fail(f"layer {digest}: {m.name!r} resolves outside the image root")
                base = rel.name
                if base == ".wh..wh..opq":
                    d = root / rel.parent
                    for c in d.iterdir() if d.is_dir() else []:
                        shutil.rmtree(c) if c.is_dir() and not c.is_symlink() else c.unlink()
                    continue
                if base.startswith(".wh."):
                    t = root / rel.parent / base[4:]
                    if t.is_dir() and not t.is_symlink():
                        shutil.rmtree(t)
                    elif t.exists() or t.is_symlink():
                        t.unlink()
                    continue
                dest = root / rel
                if (dest.exists() or dest.is_symlink()) and not (m.isdir() and dest.is_dir() and not dest.is_symlink()):
                    shutil.rmtree(dest) if dest.is_dir() and not dest.is_symlink() else dest.unlink()
                if m.islnk():
                    link = Path(os.path.normpath(m.linkname.lstrip("/")))
                    if ".." in link.parts:
                        fail(f"layer {digest}: unsafe hard link {m.linkname!r}")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    os.link(root / link, dest)
                    continue
                # Owners, modes (setuid included) and symlinks kept as in the image.
                layer.extract(m, root, filter="fully_trusted", numeric_owner=True)
    return root


def record_config(root, config):
    cfg = config.get("config") or {}
    scan = root / ".temper-scan"
    scan.mkdir(mode=0o755)
    (scan / "user").write_text((cfg.get("User") or "") + "\n")
    (scan / "env").write_text("".join(f"{e}\n" for e in cfg.get("Env") or []))
    for f in scan.iterdir():
        f.chmod(0o644)


def evaluate(ds, root, out, stem):
    res, rep = out / f"{stem}.xml", out / f"{stem}.html"
    env = dict(os.environ, OSCAP_PROBE_ROOT=str(root))
    p = subprocess.run(["oscap", "xccdf", "eval", "--profile", PROFILE, "--results", str(res),
                        "--report", str(rep), str(ds)], env=env, capture_output=True, text=True)
    # 0: all pass; 2: some rule failed. Anything else is an error.
    if p.returncode not in (0, 2):
        fail(f"oscap failed ({p.returncode}): {p.stderr.strip()[-2000:]}")
    results = {}
    for rr in ET.parse(res).getroot().iter(f"{{{X12}}}rule-result"):
        results[rr.get("idref")] = rr.findtext(f"{{{X12}}}result")
    return results, (res, rep)


def main():
    if len(sys.argv) < 6:
        fail("usage: scan.py <datastream> <rules.yaml> <image.tar> <name> <out dir> [allowed check ...]")
    ds, rules_yaml, tar, name, out = sys.argv[1:6]
    allowed = set(sys.argv[6:])
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    decisions = yaml.safe_load(Path(rules_yaml).read_text())["rules"]
    # XCCDF rule id -> (SRG id, check)
    by_rule = {f"xccdf_io.github.malisec.temper_rule_{d['rule'].removesuffix('_rule')}": (k, d.get("check"))
               for k, d in decisions.items()}
    img = Image(tar)
    failed = False
    platforms = 0
    for arch, config, layers in img.manifests():
        platforms += 1
        root = SCRATCH / f"{name}-{arch}"
        if root.exists():
            shutil.rmtree(root)
        try:
            root = unpack(img, layers, root)
            record_config(root, config)
            results, files = evaluate(ds, root, out, f"{name}-{arch}")
        finally:
            shutil.rmtree(SCRATCH / f"{name}-{arch}", ignore_errors=True)
        if os.environ.get("HOST_UID"):
            for f in files:
                os.chown(f, int(os.environ["HOST_UID"]), int(os.environ.get("HOST_GID", os.environ["HOST_UID"])))
        if set(results) != set(by_rule):
            fail(f"{name}/{arch}: the results do not cover the profile's {len(by_rule)} requirements")
        counts = collections.Counter(results.values())
        bad = [(by_rule[r], v) for r, v in results.items() if v in BAD]
        excepted = collections.Counter(c for (_, c), _ in bad if c in allowed)
        real = sorted((s, c, v) for (s, c), v in bad if c not in allowed)
        summary = " ".join(f"{k}={counts[k]}" for k in sorted(counts))
        if real:
            failed = True
            print(f"STIG FAILURE: {name}/{arch}: {summary}")
            for s, c, v in real:
                print(f"  {v}: {s} (check {c})")
        else:
            note = f"; allowed: {', '.join(f'{c} ({n})' for c, n in sorted(excepted.items()))}" if excepted else ""
            print(f"stig OK: {name}/{arch}: {summary}{note}")
    if platforms == 0:
        fail(f"{tar}: no image manifests")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
