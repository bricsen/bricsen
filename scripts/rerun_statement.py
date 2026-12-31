#!/usr/bin/env python3
"""Turn a re-run result into the arguments of "bricsen attest".

    scripts/rerun_statement.py RESULT.json NAME@VERSION

Prints one argument per line. The result file comes from a job that ran a
publisher's commands, so nothing in it is trusted: every value used must have
the exact form expected, the result must be about the manifest in this index,
byte for byte, it must be about the block asked for and the archive that
manifest pins, and the claims it calls reproduced must be exactly the claims
that manifest marks proven. So an accepted result adds nothing the index does
not already say, and what is printed follows from the index alone. Nothing
from the result is run.

The result is not what shows that the proofs passed: scripts/rerun_job.py
asks GitHub whether the block's own re-run job succeeded.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ID = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
BLOCK = re.compile(r"([a-z0-9][a-z0-9-]*)@([0-9A-Za-z.+-]+)")


def fail(msg):
    print(f"rerun_statement: {msg}", file=sys.stderr)
    sys.exit(2)


def main():
    if len(sys.argv) != 3:
        fail("usage: rerun_statement.py RESULT.json NAME@VERSION")
    asked = BLOCK.fullmatch(sys.argv[2])
    if not asked:
        fail(f"{sys.argv[2]!r} is not NAME@VERSION")
    name, version = asked.groups()
    raw = Path(sys.argv[1]).read_bytes()
    if len(raw) > 1 << 20:
        fail("the result is larger than 1 MiB")
    r = json.loads(raw)
    if not isinstance(r, dict):
        fail("the result is not an object")

    if r.get("block") != name or r.get("version") != version:
        fail(f"the result is about {r.get('block')}@{r.get('version')}, not {name}@{version}")
    manifest = ROOT / "index" / name / version / "block.yaml"
    held = manifest.read_bytes()
    here = "sha256:" + hashlib.sha256(held).hexdigest()
    if r.get("manifest_digest") != here:
        fail(f"the result is about manifest {r.get('manifest_digest')}, and the index holds {here}")
    m = yaml.safe_load(held)
    archives = [a.get("digest") for a in m.get("artifacts", []) if a.get("type") == "archive"]
    artifact = (r.get("artifact") or {}).get("digest") if isinstance(r.get("artifact"), dict) else None
    if not isinstance(artifact, str) or not DIGEST.fullmatch(artifact) or archives != [artifact]:
        fail(f"the result is about archive {artifact!r}, and the manifest pins {archives}")
    reproduced, missed = r.get("reproduced"), r.get("not_reproduced")
    if not isinstance(reproduced, list) or not reproduced or missed != []:
        fail("the result does not say that every proven claim was reproduced")
    for claim in reproduced:
        if not isinstance(claim, str) or not ID.fullmatch(claim):
            fail(f"{claim!r} is not a claim id")
    # A re-run confirms the claims the manifest marks proven, all of them and
    # no other: a result cannot add a claim that no proof was run for.
    proven = sorted(c["id"] for c in m.get("claims", []) if c.get("evidence") == "proven")
    if len(set(reproduced)) != len(reproduced) or sorted(reproduced) != proven:
        fail(f"the result calls {sorted(reproduced)} reproduced, and the manifest's proven claims are {proven}")

    args = ["-block", f"{name}@{version}", "-artifact", artifact, "-role", "re-runner", "-basis", "first-hand"]
    for claim in proven:
        args += ["-confirm", f"{claim}=proven"]
    print("\n".join(args))


if __name__ == "__main__":
    main()
