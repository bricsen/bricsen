#!/usr/bin/env python3
"""Re-run a block's proofs from its released archive.

    scripts/rerun.py index/NAME/VERSION/block.yaml --work DIR --out RESULT.json

Downloads the manifest's archive, checks it against the digest the manifest
pins, unpacks it, and runs each proven claim's "reproduce" steps there. Writes
what happened to RESULT.json and exits 0 only when every proven claim's steps
ran and succeeded.

    scripts/rerun.py --list index

Prints the blocks it can re-run, as a JSON list of NAME@VERSION: those with
one release archive and at least one proven claim.

The steps are commands that the block's publisher wrote. Run this only where
such commands can do no harm: with no secrets, no write access and no signing
identity. It gives them an environment of its own, with none of the caller's
variables, and nothing here signs or publishes anything.
"""
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

import yaml


def fail(msg):
    print(f"rerun: {msg}", file=sys.stderr)
    sys.exit(2)


def digest_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


def fetch(url, dest, limit):
    """Download url to dest, refusing anything but https and anything over limit bytes."""
    if not url.startswith("https://"):
        fail(f"the archive URL is not https: {url}")
    got = 0
    with urllib.request.urlopen(url, timeout=120) as r, open(dest, "wb") as f:
        if not r.geturl().startswith("https://"):
            fail(f"the archive URL redirects away from https: {r.geturl()}")
        while chunk := r.read(1 << 20):
            got += len(chunk)
            if got > limit:
                fail(f"the archive is larger than {limit} bytes")
            f.write(chunk)


def unpack(archive, dest):
    """Unpack into dest and return the folder the steps run in.

    The "data" filter refuses members that would land outside dest, links that
    point outside it, and device files.
    """
    with tarfile.open(archive) as t:
        t.extractall(dest, filter="data")
    top = [p for p in dest.iterdir()]
    return top[0] if len(top) == 1 and top[0].is_dir() else dest


def listed(index):
    """The blocks in an index that this can re-run, as NAME@VERSION."""
    out = []
    for path in sorted(index.glob("*/*/block.yaml")):
        m = yaml.safe_load(path.read_bytes())
        archives = [a for a in m.get("artifacts", []) if a.get("type") == "archive"]
        proven = [c for c in m.get("claims", []) if c.get("evidence") == "proven"]
        if len(archives) == 1 and proven:
            out.append(f"{path.parent.parent.name}@{path.parent.name}")
    return out


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--list":
        print(json.dumps(listed(Path(sys.argv[2]))))
        return
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("manifest", type=Path)
    ap.add_argument("--work", type=Path, required=True, help="an empty folder to download and unpack into")
    ap.add_argument("--out", type=Path, required=True, help="where to write the result")
    ap.add_argument("--timeout", type=int, default=3600, help="seconds allowed for one list of steps")
    ap.add_argument("--max-bytes", type=int, default=256 << 20, help="the largest archive to download")
    args = ap.parse_args()

    raw = args.manifest.read_bytes()
    m = yaml.safe_load(raw)
    archives = [a for a in m.get("artifacts", []) if a.get("type") == "archive"]
    if len(archives) != 1:
        fail(f"the manifest lists {len(archives)} archive artifacts; it takes exactly one to know what to unpack")
    artifact = archives[0]

    # Claims that share one list of steps share one run.
    # A claim may say its proof is another claim's (same_as).
    proofs = {c["id"]: c.get("proof") or {} for c in m.get("claims", [])}

    def steps_of(claim):
        seen = set()
        while "same_as" in proofs.get(claim, {}) and claim not in seen:
            seen.add(claim)
            claim = proofs[claim]["same_as"]
        return tuple(proofs.get(claim, {}).get("reproduce") or [])

    runs = {}
    for c in m.get("claims", []):
        if c.get("evidence") == "proven":
            runs.setdefault(steps_of(c["id"]), []).append(c["id"])
    if not runs:
        fail("the manifest has no proven claim")

    args.work.mkdir(parents=True, exist_ok=True)
    if any(args.work.iterdir()):
        fail(f"{args.work} is not empty")
    archive, tree, home = args.work / "archive", args.work / "tree", args.work / "home"
    tree.mkdir()
    home.mkdir()
    fetch(artifact["url"], archive, args.max_bytes)
    got = digest_of(archive)
    if got != artifact["digest"]:
        fail(f"the download is {got}, and the manifest pins {artifact['digest']}")
    root = unpack(archive, tree)

    # The steps get a home of their own and none of the caller's variables,
    # so nothing the caller holds, such as a token, reaches them.
    env = {
        "HOME": str(home),
        "PATH": os.environ.get("RERUN_PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "LANG": "C.UTF-8",
        "CARGO_TERM_COLOR": "never",
    }
    for name in ("HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE", "CARGO_HTTP_CAINFO"):
        if name in os.environ:  # how this machine reaches the network, if it needs telling
            env[name] = os.environ[name]

    result = {
        "block": m["block"]["name"],
        "version": m["block"]["version"],
        "manifest_digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "artifact": {"type": "archive", "url": artifact["url"], "digest": got},
        "platform": f"{platform.machine()} {platform.system()} {platform.release()}",
        "runs": [],
        "reproduced": [],
        "not_reproduced": [],
    }
    for steps, claims in runs.items():
        run = {"claims": claims, "steps": list(steps)}
        if not steps:
            run["outcome"] = "the manifest gives no steps"
            result["not_reproduced"] += claims
            result["runs"].append(run)
            continue
        # One shell for the whole list: a step may set what a later one needs.
        script = "set -euo pipefail\n" + "\n".join(steps) + "\n"
        print(f"== running for {', '.join(claims)}:\n{script}", flush=True)
        began = time.monotonic()
        try:
            code = subprocess.run(["bash", "-c", script], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                  timeout=args.timeout).returncode
            run["outcome"] = "passed" if code == 0 else f"exit {code}"
        except subprocess.TimeoutExpired:
            code = None
            run["outcome"] = f"no end after {args.timeout} seconds"
        run["seconds"] = round(time.monotonic() - began)
        result["reproduced" if code == 0 else "not_reproduced"] += claims
        result["runs"].append(run)

    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    sys.exit(0 if not result["not_reproduced"] else 1)


if __name__ == "__main__":
    main()
