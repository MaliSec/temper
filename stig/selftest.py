"""selftest.py: check the fips-provider check against known configurations.

  python3 selftest.py <oval.xml> <openssl-gofips.cnf>

Builds a minimal -fips image tree from the configuration temper-gofips ships
(providers/gofips/openssl-gofips.cnf) and evaluates the fips-provider OVAL
definition against it, which must pass, and against broken variants, each
of which must fail. Exits 1 if any case comes out otherwise.

Runs as root in the scanner image (scripts/check-stig.sh), before any image
is scanned.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEF = "oval:io.github.malisec.temper:def:8"
SCRATCH = Path("/scan/selftest")


def tree(root, cnf, env="OPENSSL_CONF=/etc/ssl/openssl-gofips.cnf\n"):
    for d in ("etc/ssl", "usr/lib/apk/db", "usr/lib/ossl-modules", ".temper-scan"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / "etc/ssl/openssl.cnf").write_text(cnf)
    (root / "etc/ssl/openssl-gofips.cnf").write_text(cnf)
    (root / "usr/lib/apk/db/installed").write_text("P:temper-gofips\nV:0\n\n")
    (root / "usr/lib/ossl-modules/gofips.so").write_bytes(b"")
    (root / ".temper-scan/env").write_text(env)


def evaluate(oval, root):
    p = subprocess.run(["oscap", "oval", "eval", "--id", DEF, oval],
                       env=dict(os.environ, OSCAP_PROBE_ROOT=str(root)), capture_output=True)
    m = re.search(rf"Definition {re.escape(DEF)}: (\w+)", p.stdout.decode(errors="replace"))
    return m.group(1) if m else f"no result (exit {p.returncode})"


def main():
    oval, cnf_path = sys.argv[1:3]
    good = Path(cnf_path).read_text()
    if "openssl_conf = openssl_init" not in good:
        sys.exit(f"selftest.py: {cnf_path} has no 'openssl_conf = openssl_init' line to vary")
    first_section = good.index("\n[")
    cases = [
        ("the shipped configuration", good, None, "true"),
        # OpenSSL reads openssl_conf only from the default section.
        ("openssl_conf in a named section",
         good.replace("openssl_conf = openssl_init\n", "") + "\n[misplaced]\nopenssl_conf = openssl_init\n", None, "false"),
        ("no openssl_conf", good.replace("openssl_conf = openssl_init\n", ""), None, "false"),
        ("gofips not activated", re.sub(r"(\[gofips_sect\][^\[]*?)activate = 1\n", r"\1", good), None, "false"),
        ("the default provider loaded", good.replace("gofips = gofips_sect\n", "gofips = gofips_sect\ndefault = default_sect\n"), None, "false"),
        ("fetches not preferring gofips", good.replace("default_properties = ?provider=gofips", "default_properties = fips=yes"), None, "false"),
        ("OPENSSL_CONF naming another file", good, "OPENSSL_CONF=/etc/ssl/other.cnf\n", "false"),
    ]
    if good[:first_section].count("openssl_conf") != 1:
        sys.exit(f"selftest.py: {cnf_path}: expected openssl_conf in the default section")
    failed = 0
    for i, (what, cnf, env, want) in enumerate(cases):
        if i and cnf == good and env is None:
            sys.exit(f"selftest.py: the case '{what}' did not change the configuration")
        root = SCRATCH / str(i)
        shutil.rmtree(root, ignore_errors=True)
        tree(root, cnf, *(() if env is None else (env,)))
        got = evaluate(oval, root)
        shutil.rmtree(root, ignore_errors=True)
        ok = got == want
        failed += not ok
        print(f"{'ok' if ok else 'FAIL'}: fips-provider with {what}: {got}, want {want}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
