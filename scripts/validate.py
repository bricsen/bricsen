#!/usr/bin/env python3
"""Validate every manifest in index/ and every example against its schema.

Beyond the schemas it checks what they cannot say: that capability, use and
trusted terms come from the shared lists, that ids are unique, that references between
claims, lockfiles and attestations resolve, and that a manifest sits in the
folder its name and version give.
"""
import hashlib
import json
import sys
import unicodedata
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec"
errors = []


def fail(where, message):
    errors.append(f"{where}: {message}")


def load_yaml(path):
    # Dates stay strings, as the schemas describe them.
    class Loader(yaml.SafeLoader):
        pass

    Loader.yaml_implicit_resolvers = {
        k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:timestamp"]
        for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    text = path.read_text(encoding="utf-8")
    for number, line in enumerate(text.removeprefix("\ufeff").split("\n"), 1):
        for c in line.removesuffix("\r"):
            if c != "\t" and unseen(c):
                fail(path, f"line {number}: the character U+{ord(c):04X} is not seen when the file is read")
                break
    return yaml.load(text, Loader=Loader)


def unseen(c):
    """The same rule as Unseen in internal/doc: what a reader would not see."""
    return unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") or 0xE0000 <= ord(c) <= 0xE0FFF


schemas = {p.name: json.loads(p.read_text()) for p in sorted(SPEC.glob("*.schema.json"))}
for name, schema in schemas.items():
    Draft202012Validator.check_schema(schema)
registry = Registry().with_resources(
    (s["$id"], Resource.from_contents(s)) for s in schemas.values()
)


def check(schema_name, doc, where):
    validator = Draft202012Validator(
        schemas[schema_name], registry=registry, format_checker=FormatChecker()
    )
    found = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
    for e in found:
        at = "/".join(str(p) for p in e.absolute_path) or "(top)"
        fail(where, f"{at}: {e.message}")
    return not found


def duplicates(ids):
    return sorted({i for i in ids if ids.count(i) > 1})


capabilities = set(load_yaml(SPEC / "capabilities.yaml")["capabilities"])
trusted_terms = set(load_yaml(SPEC / "trusted-terms.yaml")["trusted"])
uses = set(load_yaml(SPEC / "uses.yaml")["uses"])

manifests = {}
digests = {}
for path in sorted((ROOT / "index").glob("*/*/block.yaml")):
    where = str(path.relative_to(ROOT))
    doc = load_yaml(path)
    if not check("manifest.schema.json", doc, where):
        continue
    block = doc["block"]
    if (path.parent.parent.name, path.parent.name) != (block["name"], block["version"]):
        fail(where, f"folder does not match {block['name']}/{block['version']}")
    for cap in block["capabilities"]:
        if cap not in capabilities:
            fail(where, f"capability {cap!r} is not in spec/capabilities.yaml")
    for use in block.get("used_for", []):
        if use not in uses:
            fail(where, f"used_for {use!r} is not in spec/uses.yaml")
    claim_ids = [c["id"] for c in doc["claims"]]
    for dup in duplicates(claim_ids):
        fail(where, f"claim id {dup!r} is used twice")
    for dup in duplicates([l["id"] for l in doc["limitations"]]):
        fail(where, f"limitation id {dup!r} is used twice")
    by_id = {c["id"]: c for c in doc["claims"]}
    for claim in doc["claims"]:
        for term in claim.get("trusted", []):
            if term not in trusted_terms:
                fail(where, f"claim {claim['id']}: {term!r} is not in spec/trusted-terms.yaml")
        same_as = claim.get("proof", {}).get("same_as")
        if same_as is not None:
            target = by_id.get(same_as)
            if target is None or "same_as" in target.get("proof", {"same_as": 0}):
                fail(where, f"claim {claim['id']}: proof.same_as must name a claim with a full proof")
        for cap in claim.get("capabilities", []):
            if cap not in block["capabilities"]:
                fail(where, f"claim {claim['id']}: it says it is about {cap!r}, which is not a capability of the block")
        for dup in duplicates([c["id"] for c in claim.get("conditions", [])]):
            fail(where, f"claim {claim['id']}: condition id {dup!r} is used twice")
        for cond in claim.get("conditions", []):
            for other in cond.get("met_by", []):
                target = by_id.get(other)
                if target is None or other == claim["id"] or not target["subjects"]:
                    fail(where, f"claim {claim['id']}: condition {cond['id']!r}: met_by must name another claim that has a subject")
    leads = {c["id"]: [o for cond in c.get("conditions", []) for o in cond.get("met_by", [])] for c in doc["claims"]}
    state = {}

    def loops(start):
        # Depth first with a stack of its own: a long chain of claims must
        # not run into Python's limit on nested calls. 1 marks a claim on
        # the path being followed, 2 one that is done.
        if state.get(start) == 2:
            return False
        state[start] = 1
        stack = [(start, iter(leads.get(start, [])))]
        while stack:
            cid, rest = stack[-1]
            nxt = next(rest, None)
            if nxt is None:
                state[cid] = 2
                stack.pop()
            elif state.get(nxt) == 1:
                return True
            elif state.get(nxt) != 2:
                state[nxt] = 1
                stack.append((nxt, iter(leads.get(nxt, []))))
        return False

    for claim in doc["claims"]:
        if loops(claim["id"]):
            fail(where, f"claim {claim['id']}: its conditions are met by claims whose own conditions lead back to it through met_by")
            break
    manifests[(block["name"], block["version"])] = doc
    digests[(block["name"], block["version"])] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()

if not manifests:
    fail("index/", "no manifests found")

EXAMPLES = ROOT / "examples"

for path in sorted(EXAMPLES.glob("*.policy.yaml")):
    where = str(path.relative_to(ROOT))
    doc = load_yaml(path)
    if check("policy.schema.json", doc, where):
        for dup in duplicates([a["id"] for a in doc.get("attestors", [])]):
            fail(where, f"attestor id {dup!r} is used twice")
        for rule in doc.get("require", []):
            cap = rule["capability"]
            prefix = cap[:-1] if cap.endswith(".*") else None
            known = any(c.startswith(prefix) for c in capabilities) if prefix else cap in capabilities
            if not known:
                fail(where, f"require: {cap!r} matches nothing in spec/capabilities.yaml")

for path in sorted(EXAMPLES.glob("*.lock")):
    if path.name == "Cargo.lock":
        # The example project's own package lockfile, not a Bricsen one.
        continue
    where = str(path.relative_to(ROOT))
    doc = load_yaml(path)
    if not check("lock.schema.json", doc, where):
        continue
    for entry in doc["blocks"]:
        key = (entry["name"], entry["version"])
        manifest = manifests.get(key)
        if manifest is None:
            fail(where, f"{key[0]} {key[1]} is not in index/")
            continue
        if entry["artifact"] not in manifest["artifacts"]:
            fail(where, f"{key[0]}: artifact is not one the manifest lists")
        claims = {c["id"] for c in manifest["claims"]}
        limits = {l["id"] for l in manifest["limitations"]}
        for relied in entry["relied_on"]:
            if relied["claim"] not in claims:
                fail(where, f"{key[0]}: relied-on claim {relied['claim']!r} is not in the manifest")
            left_to_caller = {
                cond["id"]
                for c in manifest["claims"] if c["id"] == relied["claim"]
                for cond in c.get("conditions", []) if cond["enforced"] == "caller"
            }
            for cond in relied.get("caller_ensures", []):
                if cond not in left_to_caller:
                    fail(where, f"{key[0]}: {cond!r} is not a condition of {relied['claim']!r} left to the caller")
            can_meet = {
                (cond["id"], other)
                for c in manifest["claims"] if c["id"] == relied["claim"]
                for cond in c.get("conditions", []) for other in cond.get("met_by", [])
            }
            relied_claims = {r["claim"] for r in entry["relied_on"]}
            for met in relied.get("met_by", []):
                if (met["condition"], met["claim"]) not in can_meet:
                    fail(where, f"{key[0]}: the manifest does not say {met['claim']!r} meets {met['condition']!r} of {relied['claim']!r}")
                elif met["claim"] not in relied_claims:
                    fail(where, f"{key[0]}: {met['claim']!r} meets a condition and is not itself relied on")
        for cap in entry.get("selection", {}).get("request", {}).get("capabilities", []):
            if cap not in capabilities:
                fail(where, f"{key[0]}: requested capability {cap!r} is not in spec/capabilities.yaml")
            elif cap not in manifest["block"]["capabilities"]:
                fail(where, f"{key[0]}: the block does not have the requested capability {cap!r}")
        for lim in entry.get("acknowledged_limitations", []):
            if lim not in limits:
                fail(where, f"{key[0]}: limitation {lim!r} is not in the manifest")

for path in sorted((EXAMPLES / "attestations").glob("*.yaml")):
    where = str(path.relative_to(ROOT))
    doc = load_yaml(path)
    if not check("attestation.schema.json", doc.get("predicate"), where):
        continue
    if not (doc.get("signer") or {}).get("identity"):
        fail(where, "signer.identity is missing")
    # An attestation is about one manifest: the one whose digest it names.
    digest = doc["predicate"]["manifest_digest"]
    about = [m for key, m in manifests.items() if digests[key] == digest]
    if not about:
        fail(where, f"manifest_digest {digest} is not the digest of any manifest in index/")
        continue
    if doc.get("subject") not in about[0]["artifacts"]:
        fail(where, "subject is not an artifact of the manifest it names")
        continue
    claims = {c["id"] for c in about[0]["claims"]}
    for claim in doc["predicate"]["claims"]:
        if claim["id"] not in claims:
            fail(where, f"claim {claim['id']!r} is not in the manifest")

if errors:
    print("\n".join(errors))
    sys.exit(1)
print(f"ok: {len(schemas)} schemas, {len(manifests)} manifest(s), examples valid")
