<p align="center"><img src="assets/logo.svg" alt="Bricsen" width="280"></p>

# Bricsen

*Bricsen* is Welsh for "a brick".

Bricsen is a registry of vetted software building blocks for AI agents. An agent searches it
while planning a project, pins the blocks it chooses, and a check in CI confirms on every build
that each pin still holds.

Each block carries standard metadata: what it is for, what it solves, what is established about
it and by whom, and where it stops.

**Status: pre-release.** Only the formats exist so far, and they may change without notice.

## How it works

- **A publisher states claims** about a block in its manifest, `block.yaml`. Each claim is one
  checkable sentence about one function, binary or image, with an evidence level.
- **Attestors sign statements about those claims** for one exact artifact. An attestor can be the
  publisher, an auditor, someone who re-ran a proof, or the registry's curator.
- **A project decides whose signatures count**, in `bricsen.policy.yaml`, and how strict to be:
  `trusted-only`, `trusted-preferred` or `open`.
- **A lockfile, `bricsen.lock`, records what the project relied on.** If a claim it relied on
  loses its attestation, the build fails or warns, even though the code did not change.

Bricsen does not hold the blocks themselves. Code stays where it is published and is pinned by
digest or commit.

## Evidence levels

| Level | Meaning |
|---|---|
| `proven` | Machine-checked proof of the stated property, with a stated list of what is still trusted |
| `audited` | Independent human review with a published report |
| `fuzzed` | Sustained fuzzing, or differential testing against independent implementations |
| `tested` | A test or conformance suite |
| `asserted` | The publisher says so, with nothing else behind it |

A claim's level for a given project is the highest one backed by an attestor that project trusts
for that level. No claim may say "verified" or "secure" on its own: it names the property, its
conditions and what it still rests on.

## Layout

| Path | Contents |
|---|---|
| `spec/` | JSON Schemas for the manifest, attestation, policy and lockfile, and the shared lists of capability terms, "used for" terms and "still trusted" terms |
| `index/` | One reviewed `block.yaml` per block version, at `index/<name>/<version>/` |
| `examples/` | An example policy, lockfile and attestation |
| `scripts/validate.py` | Checks every manifest and example against the schemas and against each other |

Planned, not here yet: the `bricsen` command-line tool with its MCP server, and a GitHub Action
that runs `bricsen verify`.

## Check your changes

```bash
pip install -r requirements.txt
python scripts/validate.py
```

## License

Everything in this repository is under the [Apache License 2.0](LICENSE). That includes the data:
the schemas, the term lists and every manifest in `index/`. A manifest contributed here is
contributed under the same license.
