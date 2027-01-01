#!/usr/bin/env python3
"""Turn a manifest Bricsen wrote into the arguments of "bricsen attest".

    scripts/described_statement.py NAME@VERSION
    scripts/described_statement.py --list

Prints one argument per line, for a statement in the role of curator. What
the statement says is what Bricsen did and no more: it read the public
documents a claim rests on and checked the manifest's words against them. So
the basis is "recorded", never "first-hand", and a claim is confirmed at the
level the manifest states.

A claim stated as proven is left out. Bricsen has not run those proofs, and
its word on a proof is the re-run in .github/workflows/attest.yml, not this.

Only blocks listed in scripts/described.txt are taken, and only when their
manifest says that Bricsen described them. Everything printed follows from
the index and that list. Nothing from a manifest is run.

--list prints the listed blocks as a JSON list of NAME@VERSION.
"""
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
BLOCK = re.compile(r"([a-z0-9][a-z0-9-]*)@([0-9A-Za-z.+-]+)")
ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
# No whitespace, so that a link cannot become two arguments.
URL = re.compile(r"https://[^\s]+")
CONFIRMED = ("audited", "fuzzed", "tested")


def fail(msg):
    print(f"described_statement: {msg}", file=sys.stderr)
    sys.exit(2)


def listed():
    out = []
    for line in (ROOT / "scripts" / "described.txt").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not BLOCK.fullmatch(line):
            fail(f"{line!r} in scripts/described.txt is not NAME@VERSION")
        out.append(line)
    if len(set(out)) != len(out):
        fail("scripts/described.txt names a block twice")
    return out


def main():
    if sys.argv[1:] == ["--list"]:
        print(json.dumps(listed()))
        return
    if len(sys.argv) != 2:
        fail("usage: described_statement.py NAME@VERSION | --list")
    asked = BLOCK.fullmatch(sys.argv[1])
    if not asked:
        fail(f"{sys.argv[1]!r} is not NAME@VERSION")
    if sys.argv[1] not in listed():
        fail(f"{sys.argv[1]} is not in scripts/described.txt")
    name, version = asked.groups()
    m = yaml.safe_load((ROOT / "index" / name / version / "block.yaml").read_bytes())
    block = m.get("block") or {}
    if block.get("name") != name or block.get("version") != version:
        fail(f"the manifest is about {block.get('name')}@{block.get('version')}, not {name}@{version}")
    if not str(m.get("x-described-by", "")).startswith("Bricsen"):
        fail("the manifest does not say that Bricsen described it")

    # The first artifact is the one levels and origin are worked out for.
    first = (m.get("artifacts") or [{}])[0]
    if first.get("type") == "git":
        commit = first.get("commit", "")
        if not COMMIT.fullmatch(commit):
            fail("the first artifact's commit is not a full hash")
        artifact = f"gitCommit:{commit}"
    else:
        artifact = first.get("digest", "")
        if not DIGEST.fullmatch(artifact):
            fail("the first artifact has no sha256 digest")

    args = ["-block", f"{name}@{version}", "-artifact", artifact, "-role", "curator", "-basis", "recorded"]
    confirmed, evidence = 0, []
    for claim in m.get("claims", []):
        cid, level = claim.get("id", ""), claim.get("evidence")
        if not ID.fullmatch(cid):
            fail(f"{cid!r} is not a claim id")
        if level not in CONFIRMED:
            continue
        args += ["-confirm", f"{cid}={level}"]
        confirmed += 1
        reports = [a.get("report", "") for a in (claim.get("review") or {}).get("audits", [])]
        for kind, urls in (("report", reports), ("other", claim.get("refs") or [])):
            for url in urls:
                if isinstance(url, str) and URL.fullmatch(url) and (kind, url) not in evidence:
                    evidence.append((kind, url))
    if not confirmed:
        fail("the manifest has no claim stated as audited, fuzzed or tested")
    reported = {url for kind, url in evidence if kind == "report"}
    for kind, url in evidence:
        if kind == "other" and url in reported:
            continue
        args += ["-evidence", f"{kind}={url}"]
    print("\n".join(args))


if __name__ == "__main__":
    main()
