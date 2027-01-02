# Getting started with Bricsen

This takes a project from nothing to a check that passes.

**1. Install the tool.** Download it for your platform from the
[releases](https://github.com/bricsen/bricsen/releases), or, with Go:

```
go install github.com/bricsen/bricsen/cmd/bricsen@latest
```

[Installing](install.md) has the other ways, and how to check a download.

**2. Write the project's policy**, `bricsen.policy.yaml`, at the top of the project. It says
how strict to be, whose signatures count and for which evidence levels, and what evidence each
kind of block needs. This one trusts what Bricsen itself signs:

```yaml
schema: bricsen/policy/v0
trust: trusted-preferred        # or trusted-only, or open
attestors:
  # Bricsen re-runs proofs itself and signs what it reproduced.
  - id: registry-curator
    identity: https://github.com/bricsen/bricsen/.github/workflows/attest.yml@refs/heads/main
    issuer: https://token.actions.githubusercontent.com
    levels: [proven, audited, fuzzed, tested]
  # Bricsen's reading of other people's public reports, for the blocks it
  # described itself. It ran no proof there, so it does not back "proven".
  - id: registry-describer
    identity: https://github.com/bricsen/bricsen/.github/workflows/describe.yml@refs/heads/main
    issuer: https://token.actions.githubusercontent.com
    levels: [audited, fuzzed, tested]
require:
  - capability: serialization.*
    min_evidence: fuzzed
```

A policy with no attestors is accepted, and then every claim counts as `asserted`. Start with
`trusted-preferred`: under `trusted-only`, a block whose publisher signs nothing cannot be
chosen at all ([where a block's files came from](../README.md#where-a-blocks-files-came-from)), which
today rules out most of the networking blocks. [`examples/bricsen.policy.yaml`](../examples/bricsen.policy.yaml)
shows the other fields.

**3. Choose a block for each need.** The public index is `oci://ghcr.io/bricsen/index`, and
it needs no login. A need is named by a capability term from
[`spec/capabilities.yaml`](../spec/capabilities.yaml):

```
bricsen resolve -index oci://ghcr.io/bricsen/index -capability serialization.toml.parse -language rust -lock bricsen.lock
```

This prints the choice, the block's known hazards and the conditions it leaves to the caller,
writes the entry into `bricsen.lock`, and says what to write in the project's own files for
each form the block comes in. Once the lockfile exists, later commands find the index through
it and need no `-index`. An agent does this step through [the MCP server](../README.md#for-agents-the-mcp-server),
which can also search and describe.

**4. Handle what the block asks of its caller**, in the project's code, and only then record
it by resolving again with `-acknowledge ID` for a hazard or `-ensure CONDITION` for a
condition ([choosing a block](../README.md#choosing-a-block)).

**5. Add the block to the project**, in one of the forms step 3 printed, such as a line in
`Cargo.toml` or an image named with its digest, and build so that `Cargo.lock` is up to date.
`verify` reads what is installed from `Cargo.lock`, and fails when that file does not follow
`Cargo.toml`.

**6. List the dependencies that are not blocks**, each with the reason it is there:

```
bricsen unvetted -reason "No block offers an HTTP server yet"
```

**7. Check.**

```
bricsen verify
```

It exits 0 when the build may go on, 1 when it may not, and 2 when the check could not run.
Warnings do not fail it. Expect some that nothing in the project can remove, such as
`origin-not-shown` for a block whose publisher signs nothing, and `unvetted` for each
dependency listed in step 6. Those are in the lockfile already, so `verify` prints them as
`KNOWN` and counts them apart: read the lines that say `WARN`, which are new
([warnings the lockfile already records](../README.md#warnings-the-lockfile-already-records)). [The gate](../README.md#the-gate) says what each finding means at each trust
level.

**8. Run the same check on every build**, with [the GitHub Action](../README.md#in-a-projects-workflow).

After the policy changes, run `bricsen update`: it makes every choice again under the new
policy and says what changed ([moving to a newer index](../README.md#moving-to-a-newer-index)).

The rest is in the [README](../README.md).
