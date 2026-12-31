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
| `examples/` | An example project: its policy, its lockfile, and an unsigned attestation |
| `cmd/bricsen/` | The `bricsen` command-line tool, in Go |
| `internal/` | The tool's parts: `doc` reads and validates the formats, `signed` checks signed attestations, `gate` decides whether a lockfile still holds |
| `scripts/validate.py` | Checks every manifest and example against the schemas and against each other |

Planned, not here yet: `bricsen attest`, fetching from a registry, the MCP server, and a
GitHub Action that runs `bricsen verify`.

## The gate

`bricsen verify` checks a project's lockfile against its policy. It exits 0 when the build may
go on, 1 when it may not, and 2 when it could not run.

```bash
go build -o bricsen ./cmd/bricsen
cd examples
../bricsen verify -index ../index
../bricsen verify -index ../index -unsigned-attestations attestations
```

**Signed attestations** are Sigstore bundles, `*.sigstore.json`, each holding an in-toto
statement with the predicate type `https://github.com/bricsen/bricsen/attestation/v0`:

```bash
../bricsen verify -index ../index -attestations path/to/bundles
```

`bricsen` checks each bundle's signature against Sigstore's public root, that it is in a
transparency log, and that its predicate fits the schema. The signer is the identity the
certificate proves, and the gate compares that with the policy's attestors. A bundle that fails
any check is reported and never counts.

It cannot yet fetch bundles from a registry or make them: there is no `bricsen attest`, so no
signed Bricsen attestation exists so far. `-unsigned-attestations` reads plain files for trying
things out. Nothing proves who wrote those, so do not gate a real build on it.

What a finding does depends on the project's trust level:

| Finding | `trusted-only` | `trusted-preferred` | `open` |
|---|---|---|---|
| The pinned manifest or artifact changed, the block is not in the index, or the policy changed after the lockfile was written | Fails | Fails | Fails |
| A claim the project relies on is weaker than when it was pinned, or a trusted attestor disputes it | Fails | Warns | Warns |
| A block is below the policy's minimum evidence | Fails | Warns | Passes |
| A dependency is not a block | Fails | Warns | Passes |
| A dependency is not a block, and the policy has an exception for it | Warns | Passes | Passes |

A block's evidence under a policy rule is the best level among the claims the lockfile relies on.

## Check your changes

```bash
pip install -r requirements.txt
python scripts/validate.py
go vet ./... && go test ./...
```

`bricsen digest FILE` prints the digest to put in a lockfile or an attestation after a file changes.

## License

Everything in this repository is under the [Apache License 2.0](LICENSE). That includes the data:
the schemas, the term lists and every manifest in `index/`. A manifest contributed here is
contributed under the same license.
