"""build.py: build the GPOS SRG profile's SCAP datastream.

  python3 build.py <srg.zip> <rules.yaml> <checks dir> <out dir>

Reads DISA's SRG (its XCCDF), Temper's decision per requirement
(rules.yaml) and the OVAL checks, and writes <out>/temper-gpos-ds.xml: an
XCCDF 1.2 benchmark with one profile, its OVAL definitions, composed into a
source datastream by oscap. Each requirement keeps DISA's title,
discussion, severity and identifiers, and carries Temper's decision and
reason in its rationale. Requirements with a check are evaluated by it; a
not_applicable requirement without one is reported as notapplicable; the
others (pipeline, deployer) as notchecked.

Runs in the scanner image (scripts/check-stig.sh), which has oscap.
"""
import html
import re
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

X11 = "http://checklists.nist.gov/xccdf/1.1"
X12 = "http://checklists.nist.gov/xccdf/1.2"
OVAL = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
NS = "io.github.malisec.temper"
OVAL_ID = f"oval:{NS}"
PROFILE = f"xccdf_{NS}_profile_gpos"
# not_applicable requirements without a check name a platform no system
# matches, so OpenSCAP reports them as notapplicable.
NA_PLATFORM = "cpe:/o:notapplicable"
STATUS = {
    "check": "Checked in every image",
    "not_applicable": "Not applicable to the image",
    "pipeline": "Met by Temper's build and release process",
    "deployer": "Met by the deployer, not the image",
}
SECTIONS = ["definitions", "tests", "objects", "states", "variables"]


def fail(msg):
    sys.exit(f"build.py: {msg}")


def srg_rules(zip_path):
    with zipfile.ZipFile(zip_path) as z:
        names = [n for n in z.namelist() if n.endswith("-xccdf.xml")]
        if len(names) != 1:
            fail(f"{zip_path}: expected one XCCDF file, found {names}")
        root = ET.fromstring(z.read(names[0]))
    ns = {"x": X11}
    bench = {
        "title": root.findtext("x:title", namespaces=ns),
        "version": root.findtext("x:version", namespaces=ns),
        "release": next((p.text for p in root.findall("x:plain-text", ns)
                         if p.text and p.text.startswith("Release")), ""),
    }
    rules = {}
    for r in root.iter(f"{{{X11}}}Rule"):
        srg = r.findtext("x:version", namespaces=ns)
        desc = html.unescape(r.findtext("x:description", default="", namespaces=ns))
        m = re.search(r"<VulnDiscussion>(.*?)</VulnDiscussion>", desc, re.S)
        rules[srg] = {
            "id": r.get("id"),
            "severity": r.get("severity"),
            "title": r.findtext("x:title", namespaces=ns).strip(),
            "discussion": (m.group(1) if m else desc).strip(),
            "idents": [(i.get("system"), i.text) for i in r.findall("x:ident", ns)],
        }
    return bench, rules


def oval_document(checks_dir):
    """Merge the check files into one OVAL document; map check name -> definition id."""
    ET.register_namespace("", OVAL)
    files = sorted(Path(checks_dir).glob("*.xml"))
    if not files:
        fail(f"no checks in {checks_dir}")
    merged, defs = None, {}
    for f in files:
        doc = ET.parse(f).getroot()
        d = doc.find(f"{{{OVAL}}}definitions/{{{OVAL}}}definition")
        if d is None or d.findtext(f"{{{OVAL}}}metadata/{{{OVAL}}}title") != f.stem:
            fail(f"{f}: its definition's title must be the file name, {f.stem}")
        defs[f.stem] = d.get("id")
        if merged is None:
            merged = doc
            continue
        for s in SECTIONS:
            src = doc.find(f"{{{OVAL}}}{s}")
            if src is None:
                continue
            dst = merged.find(f"{{{OVAL}}}{s}")
            if dst is None:
                dst = ET.SubElement(merged, f"{{{OVAL}}}{s}")
            dst.extend(list(src))
    if len(set(defs.values())) != len(defs):
        fail("two checks share a definition id")
    # Sections must appear in schema order.
    children = list(merged)
    for c in children:
        merged.remove(c)
    order = ["generator"] + SECTIONS
    for c in sorted(children, key=lambda c: order.index(c.tag.split("}")[1])):
        merged.append(c)
    return merged, defs



def benchmark(bench, srg, decisions, defs, oval_href):
    ET.register_namespace("xccdf", X12)
    q = lambda t: f"{{{X12}}}{t}"
    b = ET.Element(q("Benchmark"), {"id": f"xccdf_{NS}_benchmark_GPOS-SRG", "resolved": "1",
                                    "style": "SCAP_1.2", "{http://www.w3.org/XML/1998/namespace}lang": "en-US"})
    ET.SubElement(b, q("status")).text = "draft"
    ET.SubElement(b, q("title")).text = f"Temper GPOS SRG profile ({bench['title']}, V{bench['version']}, {bench['release']})"
    ET.SubElement(b, q("description")).text = (
        "Temper's container images assessed against DISA's General Purpose Operating System "
        "Security Requirements Guide. DISA publishes no STIG for container images; this profile "
        "is Temper's self-assessment, not a DISA-published STIG. Each requirement carries "
        "Temper's decision and its reason.")
    ET.SubElement(b, q("version")).text = f"V{bench['version']}"
    prof = ET.SubElement(b, q("Profile"), {"id": PROFILE})
    ET.SubElement(prof, q("title")).text = "Temper container images"
    ET.SubElement(prof, q("description")).text = "Every requirement of the SRG, with Temper's decision."
    reasons = decisions["reasons"]
    for srg_id, dec in sorted(decisions["rules"].items()):
        r = srg.get(srg_id)
        if r is None:
            fail(f"rules.yaml: {srg_id} is not in the SRG")
        if dec["rule"] != r["id"]:
            fail(f"rules.yaml: {srg_id} is {r['id']} in the SRG, not {dec['rule']}")
        rid = f"xccdf_{NS}_rule_{r['id'].removesuffix('_rule')}"
        ET.SubElement(prof, q("select"), {"idref": rid, "selected": "true"})
        rule = ET.SubElement(b, q("Rule"), {"id": rid, "severity": r["severity"], "selected": "true"})
        ET.SubElement(rule, q("version")).text = srg_id
        ET.SubElement(rule, q("title")).text = r["title"]
        ET.SubElement(rule, q("description")).text = r["discussion"]
        why = f"{STATUS[dec['status']]}. {' '.join(reasons[dec['reason']].split())}"
        if dec.get("check"):
            why += f" Check: {dec['check']}."
        ET.SubElement(rule, q("rationale")).text = why
        if dec["status"] == "not_applicable" and not dec.get("check"):
            ET.SubElement(rule, q("platform"), {"idref": NA_PLATFORM})
        for system, value in r["idents"]:
            ET.SubElement(rule, q("ident"), {"system": system}).text = value
        if dec.get("check"):
            name = defs.get(dec["check"])
            if name is None:
                fail(f"rules.yaml: {srg_id} names check {dec['check']}, which stig/checks does not define")
            c = ET.SubElement(rule, q("check"), {"system": OVAL})
            ET.SubElement(c, q("check-content-ref"), {"href": oval_href, "name": name})
    missing = set(srg) - set(decisions["rules"])
    if missing:
        fail(f"rules.yaml has no decision for {len(missing)} SRG requirement(s): {', '.join(sorted(missing))}")
    return b


def compose(out, bench):
    """Wrap the XCCDF and OVAL documents in a SCAP 1.3 source datastream.

    Wolfi's oscap is built without "ds sds-compose"; this writes the same
    structure: one component per document, and a catalog that resolves the
    benchmark's OVAL href to the OVAL component. The timestamp is the SRG's
    benchmark date, so a rebuild of the same inputs is identical.
    """
    DS = "http://scap.nist.gov/schema/scap/source/1.2"
    XL = "http://www.w3.org/1999/xlink"
    CAT = "urn:oasis:names:tc:entity:xmlns:xml:catalog"
    for p, u in (("ds", DS), ("xlink", XL), ("cat", CAT)):
        ET.register_namespace(p, u)
    m = re.search(r"Benchmark Date: (\d+ \w+ \d{4})", bench["release"])
    if not m:
        fail(f"no benchmark date in the SRG's release text: {bench['release']!r}")
    from datetime import datetime
    ts = datetime.strptime(m.group(1), "%d %b %Y").strftime("%Y-%m-%dT00:00:00")
    pre = f"scap_{NS}"
    coll = ET.Element(f"{{{DS}}}data-stream-collection", {
        "id": f"{pre}_collection_gpos", "schematron-version": "1.3"})
    stream = ET.SubElement(coll, f"{{{DS}}}data-stream", {
        "id": f"{pre}_datastream_gpos", "scap-version": "1.3", "use-case": "CONFIGURATION", "timestamp": ts})
    checklists = ET.SubElement(stream, f"{{{DS}}}checklists")
    cref = ET.SubElement(checklists, f"{{{DS}}}component-ref", {
        "id": f"{pre}_cref_temper-gpos-xccdf.xml", f"{{{XL}}}href": f"#{pre}_comp_temper-gpos-xccdf.xml"})
    cat = ET.SubElement(cref, f"{{{CAT}}}catalog")
    ET.SubElement(cat, f"{{{CAT}}}uri", {"name": "temper-gpos-oval.xml", "uri": f"#{pre}_cref_temper-gpos-oval.xml"})
    checks = ET.SubElement(stream, f"{{{DS}}}checks")
    ET.SubElement(checks, f"{{{DS}}}component-ref", {
        "id": f"{pre}_cref_temper-gpos-oval.xml", f"{{{XL}}}href": f"#{pre}_comp_temper-gpos-oval.xml"})
    for name in ("temper-gpos-oval.xml", "temper-gpos-xccdf.xml"):
        comp = ET.SubElement(coll, f"{{{DS}}}component", {"id": f"{pre}_comp_{name}", "timestamp": ts})
        comp.append(ET.parse(out / name).getroot())
    ET.ElementTree(coll).write(out / "temper-gpos-ds.xml", encoding="UTF-8", xml_declaration=True)


def main():
    if len(sys.argv) != 5:
        fail("usage: build.py <srg.zip> <rules.yaml> <checks dir> <out dir>")
    srg_zip, rules_yaml, checks_dir, out = sys.argv[1:]
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    decisions = yaml.safe_load(Path(rules_yaml).read_text())
    for k, d in decisions["rules"].items():
        if d["status"] not in STATUS:
            fail(f"rules.yaml: {k}: unknown status {d['status']}")
        if d["reason"] not in decisions["reasons"]:
            fail(f"rules.yaml: {k}: unknown reason {d['reason']}")
        if d["status"] == "check" and not d.get("check"):
            fail(f"rules.yaml: {k}: status check names no check")
        if d.get("check") and d["check"] not in decisions["checks"]:
            fail(f"rules.yaml: {k}: check {d['check']} is not listed under checks")
    bench, srg = srg_rules(srg_zip)
    oval, defs = oval_document(checks_dir)
    if set(defs) != set(decisions["checks"]):
        fail(f"rules.yaml lists checks {sorted(decisions['checks'])}, stig/checks defines {sorted(defs)}")
    ET.ElementTree(oval).write(out / "temper-gpos-oval.xml", encoding="UTF-8", xml_declaration=True)
    ET.ElementTree(benchmark(bench, srg, decisions, defs, "temper-gpos-oval.xml")).write(
        out / "temper-gpos-xccdf.xml", encoding="UTF-8", xml_declaration=True)
    for cmd in (["oscap", "oval", "validate", "temper-gpos-oval.xml"],
                ["oscap", "xccdf", "validate", "temper-gpos-xccdf.xml"]):
        subprocess.run(cmd, cwd=out, check=True)
    compose(out, bench)
    subprocess.run(["oscap", "ds", "sds-validate", "temper-gpos-ds.xml"], cwd=out, check=True)
    print(f"built {out / 'temper-gpos-ds.xml'}: {len(decisions['rules'])} requirements, {len(defs)} checks, profile {PROFILE}")


if __name__ == "__main__":
    main()
