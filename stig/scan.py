"""scan.py: assess an image tar against the GPOS SRG profile.

  python3 scan.py <datastream> <rules.yaml> <image.tar> <name> <out dir> [allowed check ...]

For each platform in the tar (an OCI layout or a Docker archive), unpacks
the layers in order into a scratch root, applying whiteouts; writes the
image's user and environment to /.temper-scan/{user,env} in that copy, as
OpenSCAP cannot read an image's config, and the files holding a PEM private
key to /.temper-scan/private-keys, as OpenSCAP's content probe errors on
binary files; and evaluates the profile against
it (OSCAP_PROBE_ROOT). Writes <out>/<name>/<platform>.xml (XCCDF results),
.html (report) and .summary.json (result counts, allowed and real failures),
after removing that image's earlier results.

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
import re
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
        """Yield (platform, config, layer digests) for each image in the tar.

        platform is <arch>, or <arch>-<variant> when the config names one.
        """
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
            plat = config.get("architecture", "unknown")
            if config.get("variant"):
                plat += f"-{config['variant']}"
            yield plat, config, [l["digest"] for l in doc["layers"]]


def resolve(root, rel):
    """rel with its parent directories resolved as the image's root would.

    Symlinks in the parents are followed within root: an absolute target
    starts again at root, and ".." stops at root, as in the container. The
    last component is not followed. The result is relative to root and
    cannot leave it.
    """
    parts, out, hops = list(rel.parts), [], 0
    while parts:
        p = parts.pop(0)
        if p in ("", ".", "/"):
            continue
        if p == "..":
            if out:
                out.pop()
            continue
        here = root.joinpath(*out, p)
        if parts and here.is_symlink():
            hops += 1
            if hops > 40:
                fail(f"too many symlinks resolving {rel}")
            target = os.readlink(here)
            if target.startswith("/"):
                out = []
            parts = list(Path(target).parts) + parts
            continue
        out.append(p)
    return Path(*out) if out else Path(".")


def member_path(digest, name):
    rel = Path(os.path.normpath(name.lstrip("/")))
    if ".." in rel.parts:
        fail(f"layer {digest}: unsafe path {name!r}")
    return rel


def remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def unpack(img, layers, root):
    """Apply the layers in order, as a container runtime would.

    Each layer's whiteouts apply to the layers below it, so they are applied
    before the layer's own entries are extracted (OCI image spec, layer
    changesets).
    """
    root.mkdir(parents=True)
    root = Path(os.path.realpath(root))
    for digest in layers:
        with tarfile.open(fileobj=io.BytesIO(img.blob(digest)), mode="r:*") as layer:
            members = layer.getmembers()
            for m in members:
                rel = member_path(digest, m.name)
                if rel.name == ".wh..wh..opq":
                    d = root / resolve(root, rel.parent / "x").parent
                    if d.is_dir() and not d.is_symlink():
                        for c in d.iterdir():
                            remove(c)
                elif rel.name.startswith(".wh."):
                    remove(root / resolve(root, rel.parent / rel.name[4:]))
            for m in members:
                rel = member_path(digest, m.name)
                if rel == Path(".") or rel.name.startswith(".wh."):
                    continue
                rel = resolve(root, rel)
                if rel == Path("."):
                    continue
                dest = root / rel
                if not (m.isdir() and dest.is_dir() and not dest.is_symlink()):
                    remove(dest)
                if m.islnk():
                    src = root / resolve(root, member_path(digest, m.linkname))
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    os.link(src, dest, follow_symlinks=False)
                    continue
                # Extract at the resolved path only. Owners, modes (setuid
                # included) and symlinks are kept as in the image.
                m = m.replace(name=str(rel), deep=False)
                layer.extract(m, root, filter="fully_trusted", numeric_owner=True)
    return root


# A complete PEM private key: header, a base64 body, the matching footer.
# Programs that parse keys contain the header text alone.
PRIVATE_KEY = re.compile(
    rb"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----\r?\n(?:[A-Za-z0-9+/=:, -]*\r?\n)*?"
    rb"[A-Za-z0-9+/=]{40,}\r?\n(?:[A-Za-z0-9+/=]*\r?\n)*?-----END \1-----")


def private_keys(root):
    """Paths of the regular files in the image that hold a PEM private key."""
    found = []
    for d, dirs, files in os.walk(root):
        for f in files:
            path = Path(d) / f
            if path.is_symlink() or not path.is_file():
                continue
            if PRIVATE_KEY.search(path.read_bytes()):
                found.append("/" + str(path.relative_to(root)))
    return sorted(found)


def record_config(root, config):
    """The image's user, environment and private-key files, for the checks."""
    cfg = config.get("config") or {}
    keys = private_keys(root)
    scan = root / ".temper-scan"
    if scan.exists() or scan.is_symlink():
        fail("the image has /.temper-scan, which the scanner reserves for the image's user and environment")
    scan.mkdir(mode=0o755)
    (scan / "user").write_text((cfg.get("User") or "") + "\n")
    (scan / "env").write_text("".join(f"{e}\n" for e in cfg.get("Env") or []))
    (scan / "private-keys").write_text("".join(f"{k}\n" for k in keys))
    for f in scan.iterdir():
        f.chmod(0o644)


def evaluate(ds, root, out, stem):
    res, rep = out / f"{stem}.xml", out / f"{stem}.html"
    env = dict(os.environ, OSCAP_PROBE_ROOT=str(root))
    p = subprocess.run(["oscap", "xccdf", "eval", "--profile", PROFILE, "--results", str(res),
                        "--report", str(rep), str(ds)], env=env, capture_output=True)
    # 0: all pass; 2: some rule failed. Anything else is an error.
    if p.returncode not in (0, 2):
        fail(f"oscap failed ({p.returncode}): {p.stderr.decode(errors='replace').strip()[-2000:]}")
    results = {}
    for rr in ET.parse(res).getroot().iter(f"{{{X12}}}rule-result"):
        results[rr.get("idref")] = rr.findtext(f"{{{X12}}}result")
    return results, (res, rep)


def main():
    if len(sys.argv) < 6:
        fail("usage: scan.py <datastream> <rules.yaml> <image.tar> <name> <out dir> [allowed check ...]")
    ds, rules_yaml, tar, name, out = sys.argv[1:6]
    allowed = set(sys.argv[6:])
    if not name or "/" in name or name.startswith("."):
        fail(f"bad image name {name!r}")
    # This image's results only, so a failed scan leaves no earlier report.
    out = Path(out) / name
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    owner = (int(os.environ["HOST_UID"]), int(os.environ.get("HOST_GID", os.environ["HOST_UID"]))) \
        if os.environ.get("HOST_UID") else None
    if owner:
        os.chown(out, *owner)
    decisions = yaml.safe_load(Path(rules_yaml).read_text())["rules"]
    # XCCDF rule id -> (SRG id, check)
    by_rule = {f"xccdf_io.github.malisec.temper_rule_{d['rule'].removesuffix('_rule')}": (k, d.get("check"))
               for k, d in decisions.items()}
    img = Image(tar)
    failed = False
    platforms = 0
    seen = set()
    for plat, config, layers in img.manifests():
        platforms += 1
        if plat in seen:
            fail(f"{tar}: two images for platform {plat}")
        seen.add(plat)
        scratch = SCRATCH / f"{name}-{plat}"
        if scratch.exists():
            shutil.rmtree(scratch)
        try:
            root = unpack(img, layers, scratch)
            record_config(root, config)
            results, files = evaluate(ds, root, out, plat)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        if owner:
            for f in files:
                os.chown(f, *owner)
        if set(results) != set(by_rule):
            fail(f"{name}/{plat}: the results do not cover the profile's {len(by_rule)} requirements")
        counts = collections.Counter(results.values())
        bad = [(by_rule[r], v) for r, v in results.items() if v in BAD]
        excepted = collections.Counter(c for (_, c), _ in bad if c in allowed)
        real = sorted((s, c, v) for (s, c), v in bad if c not in allowed)
        summary = " ".join(f"{k}={counts[k]}" for k in sorted(counts))
        # For the release manifest (scripts/cut-registry.sh).
        sj = out / f"{plat}.summary.json"
        sj.write_text(json.dumps({
            "image": name, "platform": plat,
            "results": dict(sorted(counts.items())),
            "allowed": dict(sorted(excepted.items())),
            "failures": [{"requirement": s, "check": c, "result": v} for s, c, v in real],
        }, indent=1) + "\n")
        if owner:
            os.chown(sj, *owner)
        if real:
            failed = True
            print(f"STIG FAILURE: {name}/{plat}: {summary}")
            for s, c, v in real:
                print(f"  {v}: {s} (check {c})")
        else:
            note = f"; allowed: {', '.join(f'{c} ({n})' for c, n in sorted(excepted.items()))}" if excepted else ""
            print(f"stig OK: {name}/{plat}: {summary}{note}")
    if platforms == 0:
        fail(f"{tar}: no image manifests")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
