#!/usr/bin/env python3
"""Turn a re-run result into the arguments of "bricsen attest".

    scripts/rerun_statement.py RESULT.json NAME@VERSION

Prints one argument per line. The result file comes from a job that ran a
publisher's commands, so nothing in it is trusted: every value used must have
the exact form expected, the result must be about the manifest in this index,
byte for byte, and it must be about the block asked for. Nothing from it is
run.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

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
    here = "sha256:" + hashlib.sha256(manifest.read_bytes()).hexdigest()
    if r.get("manifest_digest") != here:
        fail(f"the result is about manifest {r.get('manifest_digest')}, and the index holds {here}")
    artifact = (r.get("artifact") or {}).get("digest")
    if not isinstance(artifact, str) or not DIGEST.fullmatch(artifact):
        fail("the result names no artifact digest")
    reproduced, missed = r.get("reproduced"), r.get("not_reproduced")
    if not isinstance(reproduced, list) or not reproduced or missed != []:
        fail("the result does not say that every proven claim was reproduced")
    for claim in reproduced:
        if not isinstance(claim, str) or not ID.fullmatch(claim):
            fail(f"{claim!r} is not a claim id")

    args = ["-block", f"{name}@{version}", "-artifact", artifact, "-role", "re-runner", "-basis", "first-hand"]
    for claim in reproduced:
        args += ["-confirm", f"{claim}=proven"]
    print("\n".join(args))


if __name__ == "__main__":
    main()
