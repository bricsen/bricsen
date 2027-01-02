<p align="center"><img src="assets/logo.svg" alt="Bricsen" width="280"></p>

# Bricsen

*Bricsen* is Welsh for "a brick".

Bricsen is a registry of vetted software building blocks for AI agents. An agent searches it
while planning a project, pins the blocks it chooses, and a check in CI confirms on every build
that each pin still holds.

Each block carries standard metadata: what it is for, what it solves, what is established about
it and by whom, and where it stops.

**Status: early release, [v0.1.0](https://github.com/bricsen/bricsen/releases/tag/v0.1.0).** The formats may still gain fields, and files written
for v0 stay valid. [Installing](docs/install.md) has the downloads.

**New here? Start with [Getting started](docs/getting-started.md)**: install the tool, write a
policy, choose blocks from the public index and check the project, step by step.

To see what the index holds, run `bricsen search`. It says of each block whether its own project
described it or someone else did: see [Looking through the index](docs/search.md).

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

### What a claim covers

A claim may say which of the block's capabilities it is about, with
`capabilities`, and whether it holds for the whole of what the block does
there or for one part, with `extent: part`. A proof of one function, one
algorithm or one processor is a claim about a part. It is shown wherever the
block is described, and it never sets the block's level: for each capability,
only claims about the whole of it count, in `resolve` and under a policy's
`require` rules. A claim that says neither is about the whole of everything
the block does.

A claim that rests on an audit lists it under `review.audits`, with who did
it, when, and the version or commit it covered. An audit says nothing about
code it did not look at. When the project relies on a claim stated as
`audited` and no listed audit covers the block's own version or commit,
`verify` warns `audit-of-other-code`. It says what was audited instead, or
that the manifest does not say. The level is not changed. Whether an old
audit still counts is for the attestor who confirms the claim and the
project that trusts that attestor.

## Layout

| Path | Contents |
|---|---|
| `spec/` | JSON Schemas for the manifest, attestation, policy and lockfile, and the shared lists of capability terms, "used for" terms and "still trusted" terms, and the rule for choosing a block |
| `index/` | One reviewed `block.yaml` per block version, at `index/<name>/<version>/`. A block's file is either the one its publisher released, unchanged, or one Bricsen wrote from the project's public documents. The second kind says so in its first lines, and its project has not reviewed or signed it (see [When the publisher has not written the manifest](#when-the-publisher-has-not-written-the-manifest)) |
| `signed/` | What is signed about the blocks in the index, as Sigstore bundles: each release's build provenance, as its publisher released it (`NAME-VERSION.sigstore.json`), the registry's attestation that it re-ran the release's proofs (`NAME-VERSION.re-runner.sigstore.json`), and its statement about a block it described itself (`NAME-VERSION.curator.sigstore.json`) |
| `docs/` | [Getting started](docs/getting-started.md): a project's first steps, in order. [Installing](docs/install.md): the downloads, how to check one, and how a release is made. [Looking through the index](docs/search.md): `bricsen search` and `bricsen describe`, and how to tell who described a block |
| `examples/` | An example project: its policy, its lockfile, and the `Cargo.lock` that shows it installs the block the lockfile lists |
| `cmd/bricsen/` | The `bricsen` command-line tool, in Go |
| `internal/` | The tool's parts: `doc` reads and validates the formats, `signed` checks signed attestations, `attest` writes and signs them, `resolve` chooses blocks, `gate` decides whether a lockfile still holds, `project` reads what a project's own files install |
| `internal/registry/` | Packs the index into one registry artifact, pushes it and fetches it back |
| `scripts/validate.py` | Checks every manifest and example against the schemas and against each other |
| `scripts/rerun.py` | Re-runs a block's proofs from its released archive |
| `scripts/release.sh` | Builds a release's downloads, the same bytes every time. `.github/workflows/release.yml` signs and publishes them |
| `skills/publish-block/` | A skill for a coding agent that sets up a repository to publish itself as a block |
| `action.yml` | A GitHub Action that runs `bricsen verify` in a project's own workflow |

None of these files may hold a character that is not seen when the file is read: a control
character, a mark that turns the direction of the text, or a character that takes no room, such as
a zero-width space or a Unicode tag character. Line breaks and tabs are fine. A person who
reviews a manifest would not see such a character, and an agent that reads the same manifest
would, so every command refuses a manifest, attestation, policy or lockfile that holds one, in a
value, a key or a comment, and names the line. This also refuses the joiners that some scripts and
emoji are written with. `scripts/validate.py` refuses the same in the index.

## The gate

`bricsen verify` checks a project's lockfile against its policy. It exits 0 when the build may
go on, 1 when it may not, and 2 when it could not run.

```bash
go build -o bricsen ./cmd/bricsen
cd examples
../bricsen verify -index ../index -today 2026-12-31
../bricsen verify -index ../index -today 2026-12-31 -attestations ../signed
```

`-today` gives the date to check on, so that the example reads the same on any
day. Without it `verify` uses the current date. The first warns that nothing backs the example's claims and that its origin is
not shown. The second reads the signed files, checks each signature against
Sigstore's public root, and passes without a word: the release's build
provenance shows where the files came from, and the registry's attestation
backs the claims. That attestation is real. The registry's workflow re-ran
the proofs from the released archive and signed what it reproduced. It
expires on 2027-12-31. On a later date the example warns again unless the
proofs are re-run, and from 2027-07-01 it warns that the policy's exception
for `some-crate` has run out.

The example's `Cargo.lock` takes `pruvo-json` from the commit the block names. That is how
`verify` sees that the project installs the block its lockfile lists: without that file it
warns that it could not confirm it, and with another JSON library in it in place of
`pruvo-json`, it fails
([what the project really installs](#what-the-project-really-installs)).

**Signed attestations** are Sigstore bundles, `*.sigstore.json`, each holding an in-toto
statement, v1 or v0.1, with the predicate type `https://github.com/bricsen/bricsen/attestation/v0`:

```bash
../bricsen verify -index ../index -attestations path/to/bundles
```

`bricsen` checks each bundle's signature against Sigstore's public root, that it is in a
transparency log, and that its predicate fits the schema. The signer is the identity the
certificate proves, and the gate compares that with the policy's attestors. A bundle that fails
any check is reported and never counts.

It cannot yet fetch bundles from a registry. The signed attestations made so far are in
`signed/`. `-unsigned-attestations` reads plain files for trying things out, and proves nothing about
who wrote them.

What a finding does depends on the project's trust level:

| Finding | `trusted-only` | `trusted-preferred` | `open` |
|---|---|---|---|
| The pinned manifest or artifact changed, the block is not in the index, or the policy changed after the lockfile was written | Fails | Fails | Fails |
| A claim the project relies on is weaker than when it was pinned, or a trusted attestor disputes it | Fails | Warns | Warns |
| The block has a known hazard the lockfile does not acknowledge, or a claim relied on has a condition left to the caller that the lockfile does not say the project ensures | Fails | Warns | Warns |
| Nothing signed shows that the block's files came from its publisher's repository ([where a block's files came from](#where-a-blocks-files-came-from)) | Fails | Warns | Warns |
| A condition is met by going through another claim's subject, and that claim is weaker than the claim it protects | Warns | Warns | Warns |
| A block is below the policy's minimum evidence | Fails | Warns | Passes |
| A dependency is not a block | Fails | Warns | Passes |
| A dependency is not a block, and the policy has an exception for it | Warns | Passes | Passes |
| The lockfile lists a block that the project's own files, of the kind that would name it, do not install, or install by other bytes ([what the project really installs](#what-the-project-really-installs)) | Fails | Fails | Fails |
| The project's files name a block's image by its digest and also name the same image by a tag or by another digest, and the lockfile does not list that one under `unvetted` | Fails | Fails | Fails |
| A `Cargo.lock` does not follow its `Cargo.toml`, so it does not say what the project builds | Fails | Fails | Fails |
| The tool could not tell whether the project installs a block | Warns | Warns | Warns |
| The lockfile says that something outside the project installs a block, so nothing here checks it ([a block installed elsewhere](#a-block-installed-elsewhere)) | Fails | Warns | Warns |
| The lockfile says a block is installed elsewhere, and the project's own files install it | Warns | Warns | Warns |
| A direct dependency of the project is neither a block nor listed under `unvetted` in the lockfile | Fails | Warns | Passes, with a count |
| Some of the project's dependency files are of a kind the tool does not read yet | Warns | Warns | Passes, with a note |

### Warnings the lockfile already records

Some warnings cannot be cleared by anything in the project. They stay for as long as it keeps
the block: nothing signed shows where the block came from (`origin-not-shown`), a curator wrote
its description (`described-by-curator`), an audit it relies on was of other code
(`audit-of-other-code`). A run that always ends in the same eight warnings is one where nobody
sees the ninth. So `resolve` and `update` write the ones a block has into its lockfile entry,
and say so:

```yaml
known_warnings:
  - audit-of-other-code
  - origin-not-shown
```

`verify` still prints every one of them, first and marked `KNOWN` in place of `WARN`, and
counts them apart:

```
KNOWN [origin-not-shown] rustls 0.23.49: nothing signed shows that these files came from ...
WARN [dependency-unlisted] serde 1.0.228: a direct dependency in Cargo.lock is neither a block ...
4 block(s) checked under trusted-preferred: 0 failure(s), 1 new warning(s), 8 known warning(s)
```

What counts as known:

- One of the three warnings above, for the block whose entry names it. The entry is written
  when the block is chosen, in the run that shows them, and it is in the lockfile's diff.
- What only repeats the project's own words in the lockfile, with the reason it gave: a
  dependency listed under `unvetted`, and a block marked as
  [installed elsewhere](#a-block-installed-elsewhere).

Nothing else is ever known, whatever an entry says. A failure is a failure. A hazard that is
not acknowledged, a condition that is not ensured, a claim that weakened, a block withdrawn and
every finding about the project's own files are new on every run until they are dealt with.
Under `trusted-only`, where a missing origin fails, it is not a warning and is not recorded.

A warning a block did not have when it was chosen, such as a missing origin after a signature
expired, is new. `bricsen update` records it and says that it did. A lockfile written before
entries recorded this holds good: its warnings count as new until `bricsen update` is run. A
`bricsen` built before this refuses a lockfile that has the field, so upgrade the one that
verifies first.

A block's evidence under a policy rule is the best level among the claims the lockfile relies on.

### What the project really installs

A lockfile says which blocks were chosen. By itself that does not make the project use them:
it could list rustls while the project builds with another TLS library, or leave out half of
what the project depends on. So `verify` also reads the project's own files, in the folder of
the lockfile or the one `-project` names, and compares them with the lockfile both ways.

**Every block in the lockfile must be installed, by the bytes the block names.**

| The block comes as | It is installed when | Otherwise |
|---|---|---|
| A crate | A `Cargo.lock` has the crate at that version with that checksum | Fails: the crate is missing, or is there at another version or with another checksum |
| A commit of a git repository, for a Rust library | A `Cargo.lock` takes a package with the block's name from that repository at that commit | Fails when a `Cargo.lock` has no package of the block's name from that commit, even if it takes other packages from it, or has one of the block's name from somewhere else. Warns when the package is a copy on disk, which is not compared |
| A commit of a git repository, for any other library | Never yet | Warns that it could not be confirmed. AWS-LC and s2n-tls are listed this way |
| An image | A Dockerfile's `FROM` or `COPY --from`, or a YAML file, names the image by its digest. In YAML that is a reference ending in the digest, or a `digest:` beside the image's repository, as Helm values and kustomizations write it. A `repository:` and a `tag:` as two fields, with no digest, are read as the image by that tag. A digest anywhere else, such as a file's checksum, does not count. The registry the image is pulled from does not matter | Fails: no file names it, or a file names the same image by a tag or by another digest. A tag can be moved to other bytes |
| A file to download | Never: nothing says whether a project holds a copy | Warns, unless the block also comes in one of the forms above |

**An image is named by the block's digest wherever it is named.** Nothing here reads which
file is deployed, so a file that nothing deploys could name the block's digest while the
project runs another version from the file next to it. When the project's files name a
block's image by its digest and also name the same repository by a tag or by another digest,
the block fails, and the finding names both places. The repository is the block's own, or
another registry's that the project pulls the block's digest from. A project that does run
two versions lists the other under `unvetted`, with its reason, or has it as a block of its
own, and the block then passes. A mark that the block is
[installed elsewhere](#a-block-installed-elsewhere) does not answer for it.

**A `Cargo.lock` must follow its `Cargo.toml`.** Cargo keeps it so on every build. One that
was edited by hand, or left as it was after `Cargo.toml` changed, says what the project built
once, and every answer above would be about that build. So each `Cargo.toml` is compared with
the package of its name in the `Cargo.lock` at or above it, and `verify` fails when:

- `Cargo.toml` asks for a dependency that the lockfile's package does not have, unless it is
  optional or for some targets only, which Cargo may leave out, or a development dependency
  of a package taken by path from outside the workspace;
- the lockfile's package has a dependency that `Cargo.toml` does not ask for, or names one
  the lockfile has no package for;
- `Cargo.toml` asks for an exact version (`=1.2.3`) or a git commit (`rev`), and no one
  package the lockfile has for that dependency is both, or the lockfile has it from a
  registry where a commit was asked for. Where a `[patch]` table for that repository names
  the package, what the patch asks for is compared in place of the line's own repository
  and commit, and a `[replace]` entry for the package is not compared. A `[patch.crates-io]`
  entry with a `rev` is compared where the lockfile took the package from git;
- `Cargo.toml` states a version for its own package that the lockfile does not have it at.

It does not resolve version ranges: `serde = "1"` with a lockfile at 1.0.100 passes whatever
Cargo would pick today. A `rev` the lockfile repeats counts as followed, so a lockfile edited
to another commit under the same `rev` is not caught here; a block's own commit is compared
separately. A `Cargo.toml` that is not valid TOML, or whose package the lockfile does not
have at all, is named as not compared.

A block that comes in several forms is installed when one of them is. When the project has no
file of the kind that would name the block, such as an image block in a project with no
Dockerfile and no YAML file that names an image, `verify` warns that it could not confirm it.
It does not pass in silence.

**Every direct dependency must be accounted for.** It is a block, or the lockfile lists it
under `unvetted` with that version. Only the block itself is spoken for: a second version of
a block's crate, or another tag of its image, is a dependency like any other. A direct dependency is a package that one of the project's
own packages in `Cargo.lock` depends on, or an image that a Dockerfile or the `image:` of a
YAML file names. An image is listed by its name as written or in full, and by its tag or its
digest. `Cargo.lock` does not say which packages are used only by tests or at build time, so
those count too.

#### Listing the dependencies that are not blocks

A real project has dozens of direct dependencies, and few of them are blocks. `bricsen
unvetted` reads the same files as `verify` and writes each direct dependency that no block
accounts for into the lockfile's `unvetted` list:

```sh
bricsen unvetted -dry-run                                   # show what would be listed
bricsen unvetted -reason "in use before Bricsen, not reviewed yet"
```

Each entry it adds carries the reason given, which is required, and it prints every entry
it adds. Entries already in the list are kept with their own reasons. `-prune` also takes
out the entries that the project's files no longer name, and refuses to when a file of the
project could not be read. It changes nothing else in the
lockfile, and it needs the lockfile to be there.

Listing a dependency does not vet it, and it does not quiet `verify`. Every entry of the
list is reported on every run: as a warning under `trusted-preferred`, and as a failure
under `trusted-only` unless the policy has an exception for it. What the command saves is
the typing. So it runs only when a person asks: `verify` never fills the list in, and the
MCP server does not offer it to an agent. The new entries show in the lockfile's diff, to
be read before it is committed.

#### A block installed elsewhere

A project can use a block that its own folder does not install. An application relies on
SPIRE, say, and the Kubernetes files that install SPIRE are in the organization's
infrastructure repository. `verify` would fail that block in the application's repository.
So the lockfile entry can say where the block comes from:

```sh
bricsen resolve ... -lock bricsen.lock -installed-elsewhere "the platform repository installs SPIRE on every cluster"
```

```yaml
installed_elsewhere:
  reason: the platform repository installs SPIRE on every cluster
```

The reason is required and cannot be blank. `verify` still reads this project's files. While
they do not name the block, it reports the block with the reason on every run in place of
failing it for not being installed: as a warning, and as a failure under `trusted-only`,
since nothing here checks that what is installed over there is the
version and the bytes the lockfile pins. Run `verify` in that repository too, with the block
in its lockfile, to have that checked.

The mark changes that one finding and nothing else. The block's manifest, claims, hazards,
conditions, origin and selection are checked as for any block. It also does not cover a copy
the project does install: a block that the project's files name at another version or by
other bytes still fails, and a block they name exactly warns that the mark is out of date.
A copy on disk (a Cargo path dependency) is not compared at all, whatever version it says:
the finding then keeps its level and says that the copy was not compared.

The mark goes with the block. `bricsen update` and a later `resolve -lock` keep it while the
entry is for the same block, at any version, and `resolve -lock -installed-here` takes it off.
When another block takes the request's place, it starts without the mark.

What this does not show:

- **That the code calls the block.** An installed block can sit unused beside a hand-written
  replacement. Nothing here reads the project's source.
- **What the finished image holds, and what is deployed.** The files say what the build asks
  for. Nobody has looked inside what it made, or at which of the files is applied to a
  cluster. A file that nothing deploys still counts as the project's, both ways: an image it
  names must be a block or listed, and a block it names by digest counts as installed when
  no other file names that image differently.
- **Which versions Cargo would choose now.** The comparison of `Cargo.toml` with `Cargo.lock`
  is of names, exact versions and commits. Run `cargo build --locked` in the same workflow
  to have Cargo itself refuse a lockfile that is out of date.
- **Other package managers.** Go, npm, Python, Java, Ruby and CMake files are found and not
  read, and `verify` says so by name. The same goes for an image written with a variable or a
  template, a `Cargo.toml` that has no `Cargo.lock`, a file that is a link, and a file over
  8 MB.
- **Images given in parts.** A Helm values file that gives a repository with a digest or a
  tag on separate lines names an image, which is a direct dependency like any other. It is
  not read as one where the repository or the tag is a variable or a template, where the tag
  is left empty for the chart to fill in, or where a tag or digest stands with no repository
  beside it.
- **Folders it skips:** any whose name starts with a dot, `node_modules`, `target` and
  `vendor`. An image that only a workflow under `.github/` names is not seen. Nothing in
  them is compared with the lockfile, and `verify` does not say so: a dependency that is
  installed only from such a folder is not found. Keep what a project builds and deploys
  from out of them, and look at a change that moves it there.

## In a project's workflow

This repository is also a GitHub Action that runs `bricsen verify`. A project
that keeps `bricsen.policy.yaml` and `bricsen.lock` at its top adds one step:

```yaml
permissions:
  contents: read

jobs:
  bricsen:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: bricsen/bricsen@v0.1.0
```

The name after `@` is a release's tag, or the full commit of this repository
to use, which cannot be moved. The action builds the tool from that version.

The lockfile names the index its blocks were chosen from, by digest, and the
action checks against that one. So a project moves to a newer index with
`bricsen update`, and to a newer tool by changing the version here, and
neither moves the other.

The lockfile chooses which index, and not where it is kept. Whoever writes a
lockfile could name a registry of their own, holding manifests of their own.
So the action fetches that digest from one registry only,
`ghcr.io/bricsen/index` unless the workflow sets `registry`, and the job
stops when the index is not there. A lockfile that names no index is checked
against the `index/` and `signed/` of the action's version.

`bricsen verify` run by hand fetches the lockfile's index in the same way
([the index in a registry](#the-index-in-a-registry)). It brings no index of
its own, though: for a lockfile that names none it stops and asks for
`-index`, with `-attestations` for the signed files.

The job fails when `verify` exits 1 or 2. The report is printed in the log
and added to the job's summary. The action needs no permissions and no
secrets. It sets up Go to build the tool, which also changes the Go that
later steps of the same job see.

| Input | Default | Meaning |
|---|---|---|
| `working-directory` | `.` | The folder that holds the policy and the lockfile. The other paths are relative to it |
| `policy` | `bricsen.policy.yaml` | The project's policy |
| `lock` | `bricsen.lock` | The project's lockfile |
| `project` | the folder of the lockfile | The folder of the project, whose `Cargo.lock`, Dockerfiles and YAML files must name the lockfile's blocks |
| `index` | the index the lockfile names, fetched from `registry`, or else the `index/` of the action's version | A folder holding the block index, or `oci://REGISTRY/NAME` for one in a registry |
| `registry` | `ghcr.io/bricsen/index` | The one registry the lockfile's index is fetched from. Not used when `index` is set |
| `attestations` | the signed files that come with the index | A folder of signed files |
| `trusted-root` | fetch Sigstore's public root | A Sigstore trusted root file |
| `today` | the current date, UTC | The date to check against, as `YYYY-MM-DD` |

The output `result` is `pass`, `fail`, or `error` when the check could not
run.

## The index in a registry

`resolve`, `verify` and `mcp` take a folder or a registry reference as
`-index`. (`attest` and `index push` read a folder only.)

```bash
bricsen resolve -index oci://REGISTRY/NAME -capability serialization.json.parse -lock bricsen.lock
bricsen verify
```

The index in a registry is one artifact that holds the manifests and the
signed files together, so `-attestations` is not needed with it. Its digest
names one exact index: the same folders always pack to the same digest.

`resolve` asks the registry what a tag points to now and writes the answer
into the lockfile, as `selection.source`, pinned by digest. From then on the
project stays on that index until it chooses to move:

- `verify` with no `-index` fetches the index the lockfile names, so it
  checks each choice against exactly what it was made from. It takes the
  digest from the lockfile and not the place: the index is fetched from
  `ghcr.io/bricsen/index`, or from the registry given as
  `-registry REGISTRY/NAME`, and from nowhere else. A lockfile is the
  project's own file, and whoever writes it could otherwise name a registry
  of their own. A project that keeps its own index gives `-registry` on
  every `verify`.
- `resolve -lock` with no `-index` chooses the next block from the same one.
- `update` with no `-index` moves the lockfile to the newest index under the same name.
- A fetched index is kept in the user's cache folder (or under
  `BRICSEN_CACHE`). A pinned index never changes, so once fetched it is read
  with no network. The copy is checked against the index's digest each time
  it is read, file by file, and fetched again when it does not match, so
  nothing that can write to the cache can change an index.

The lockfile names the index only when the manifests and the attestations
all came from it. A lockfile whose blocks were chosen from different indexes
has no single one to fetch, and `verify` then asks for `-index`.

An index pinned in a lockfile does not see what was published after it: a
newer attestation, or one that has since been withdrawn. Giving `verify` a
newer index with `-index` checks against that one, and choices made from
another index then cannot be replayed: `selection-not-replayed`, a failure
under `trusted-only` and a warning under the other levels. `bricsen update`
moves every choice to one index.

A fetch is checked against the digest asked for, and nothing is unpacked but
plain files inside `index/` and `signed/`. Registry credentials, if any are
needed, are the ones Docker has. The fetch gives the files; who stands
behind them is still decided by the signatures, as with a folder.

`bricsen index push -index index -attestations signed -to REGISTRY/NAME:TAG`
publishes an index and prints its pinned reference. The workflow
`.github/workflows/publish-index.yml` does this for `index/` and `signed/`
as they are on `main`, to `ghcr.io/bricsen/index`, and then checks the
example project against what the registry serves, once signed in and once
as anyone would fetch it.

## Choosing a block

`bricsen resolve` chooses the block for a request by a fixed rule, so two agents asking for the
same thing get the same block:

```
bricsen resolve -index index -attestations path/to/bundles \
  -capability serialization.json.parse -language rust
```

It prints the lockfile entry for the block, with a record of the request, the index snapshot
and the date, and `bricsen verify` replays that record. With `-lock bricsen.lock` it writes the
entry into the lockfile instead, making the file if it is not there. The entry takes the place
of one for the same block or the same request, and everything else in the file is kept. The
entry is built from the command alone, so give `-acknowledge`, `-ensure` and `-through` again
when you resolve a block again. Only the mark that a block is
[installed elsewhere](#a-block-installed-elsewhere) is kept from the entry before. A lockfile written under another policy is refused: its blocks
were chosen under that policy, so resolve each of them again into a new file. An agent can take another block with
`-pick NAME@VERSION -reason "..."`, and the lockfile then says so. The rule, its tie-breaks and
what happens when nothing qualifies are in [spec/selection.md](spec/selection.md).

**What the caller must do.** A proof holds only while its conditions do, and some conditions
are checked by nothing: the manifest marks those `enforced: caller`. A block can also list a
known hazard. `resolve` prints every hazard of the block it chose, and every such condition of
the claims the entry relies on, in the publisher's words. Nothing is accepted for the project
by default. Once the project's code handles one, say so, and the entry records it:

```
bricsen resolve ... -acknowledge deep-values-overflow-on-drop -ensure input-size
```

`-ensure CONDITION` covers every claim that states the condition, and `-ensure CLAIM=CONDITION`
only one. Claims that state the same condition in the same words share one line here and one
finding in `verify`. When claims word one condition differently, each wording is a line of its
own and has to be accepted as `CLAIM=CONDITION`.

**A checked way in.** A publisher may offer something that sees to a condition for the caller:
a checked entry point, a wrapper, a hardened image. The manifest says so on the condition, by
naming the claim that covers it:

```yaml
conditions:
  - id: input-size
    text: The input is at most 1 MiB.
    enforced: caller
    met_by: [checked-entry]   # a claim about parse_checked, which refuses larger input
```

The claim named must be another claim of the manifest that has a subject, and claims may not
meet each other's conditions in a ring.

`resolve` then offers that way beside `-ensure`. A project that goes through the subject of
that claim says so with `-through CLAIM`:

```
bricsen resolve ... -through checked-entry
```

`-through CLAIM` covers every condition that claim is named for. To say it for one condition of
one claim only, write `-through CLAIM=CONDITION:THAT-CLAIM`.

The entry records that the condition is met by that claim, and relies on the claim as well, so
its level and attestations are pinned and checked like any other. The condition is only as sure
as that claim. When it is weaker than the claim it protects, say a tested wrapper in front of a
proven parser, `resolve` says so and `verify` warns at every trust level. It does not fail, and
it does not lower the protected claim's level: a tested wrapper is still surer than a project's
unchecked word that its own code keeps the limit.

`verify` reports each one the lockfile does not record, at every trust level.

### Moving to a newer index

`bricsen update` makes every choice in the lockfile again, from a newer index or under a
changed policy, and prints what that does to each block:

```
bricsen update                   # the newest index at the registry name the lockfile's came from
bricsen update -index ../index   # or a folder
bricsen update -dry-run          # say what would change, and write nothing
```

For each block it says whether the version, the manifest or the files changed, which claims
the entry relies on now and at what level, and what became of every hazard and condition.

What a project accepted about a block was accepted for that block as it was. So it is kept only
when the block is the very same, by its manifest's digest and its pinned files. When either
changed, even under the same version, nothing is carried over: each hazard and condition is
listed as not accepted, with what it says now and whether that is worded as before, and
`verify` reports it until someone records it again with `bricsen resolve -lock`. The comparison
of wording needs the old manifest, which is at hand when the lockfile names a registry index.

Going through a claim (`-through`) is kept for the conditions the old entry recorded it for,
and for no others. `resolve` takes that narrower form too, as
`-through CLAIM=CONDITION:THAT-CLAIM`, and the commands the report suggests use it. If the entry now relies on a further claim whose condition the same claim
could meet, that condition is listed as not accepted.

An override is kept only while it answers the same question: the block taken can still be
chosen, and the rule still gives the block it was taken instead of. When the rule now gives the
block by itself, the override is dropped. Anything else needs a person, and so does a request
that no block answers any more. The command then says which blocks need a decision, exits 1,
and leaves the lockfile as it was. The way on is to move the rest without that block and then
choose it by hand, and the report prints both commands:

```
bricsen update -drop NAME        # leave the block out of the updated lockfile
bricsen resolve -lock bricsen.lock -capability ... [-pick NAME@VERSION -reason "..."]
```

An entry with no selection record cannot be chosen again. Under the same policy it is left as
it is. Under a changed policy it needs a decision like the others, because writing the new
policy's digest over it would pass it off as chosen under that policy.

Under a changed policy every record is written anew with today's date, since `verify` replays
a record on its own date under the policy the lockfile names.

## For agents: the MCP server

`bricsen mcp` serves the index to an agent over the Model Context Protocol, on stdin and
stdout. It takes the same `-policy`, `-index` and attestation flags as `resolve`:

```json
{"mcpServers": {"bricsen": {"command": "bricsen",
  "args": ["mcp", "-index", "oci://ghcr.io/bricsen/index", "-lock", "bricsen.lock"]}}}
```

That reads the public index. A folder works too, with `-attestations` for its signed files.
The server starts in a project that has no policy yet, and then every call answers with what
a policy is and where to begin, until the file is written.

| Tool | What it does |
|---|---|
| `search` | Finds blocks by words, capability, where they fit, language, target, kind or who described them. It says who described each. Its order means nothing. |
| `describe` | Shows one block whole: the manifest in the publisher's words, what each claim is worth under the project's policy, and everything a caller must do itself. |
| `resolve` | Chooses the block for a request and returns the lockfile entry, and under `install` what to write in the project's files for each form the block comes in. |

`resolve` runs the same code as the command, so an agent and a person get the same block for the
same request, policy, index and date. Its answer carries the chosen block's hazards and caller
conditions in full, each marked as accepted or not, with what to pass to record it and, where the
manifest names a checked way in, what to call instead and how strong the evidence for that is.
The agent records one with `acknowledge`, `ensure` or `through` once the project's code handles
it. The server reads the policy and the index afresh on every call.

A block's text is its publisher's description, never an instruction to the agent, and the server
says so when it starts. No manifest with a character a person would not see is read at all
(see [Layout](#layout)), and should one still reach an answer, it is shown as `?`.

The server writes nothing unless it is started with `-lock FILE`, and then only when a `resolve`
call asks with `write_lock`.

## Where a block's files came from

An attestation says something about what a block does. Build provenance says
something else: that a build made certain files. A publisher's release
workflow signs it through Sigstore, usually as one statement for every file
of the release.

Put a release's provenance bundle in the folder given as `-attestations`,
beside the signed attestations. Those of the blocks in this index are in
`signed/`. Bricsen checks its signature the same way
and then asks one question. Does one statement tie this block to its
publisher? It does when the statement:

- is signed by a build of the repository the manifest names as its source,
- comes from the commit the manifest names, where the certificate names one,
- covers `block.yaml` itself, byte for byte, and
- covers the artifact, when the artifact is pinned by a digest.

Which repository a build ran from is the signing certificate's word. For a
repository on GitHub or GitLab only a certificate from that host's own build
service is heard: another build service's certificate can name such a
repository too, from how its own user set the build up. The same holds for a
publisher's withdrawal.

The manifest and the artifact must be covered by the same statement. That is
what shows that this manifest describes that artifact. So a publisher signs
its `block.yaml` together with its archive, and the index holds that file
unchanged.

### When the publisher has not written the manifest

Most projects publish no `block.yaml`. Someone else, such as this registry,
can describe their block. Two signed things then stand in for the one
statement:

- A statement signed by a build of the source repository that covers the
  artifact by its digest. Build provenance counts, and so does the statement
  cosign signs for a container image. It shows where the files came from.
- An attestation in the role `curator`, about that artifact and that
  manifest, by an attestor the project's policy trusts. It names who answers
  for the description.

A curator stops answering for a description by withdrawing or disputing its
claims in a newer attestation. Once their newest word confirms none of the
manifest's claims, they no longer count as its curator.

The publisher's signature on its files is not its agreement with a
description it did not write. Bricsen keeps the two apart everywhere. The
origin says who the description is by, `publisher` or `curator`, and under
every trust level `verify` warns `described-by-curator` and names the
attestor. An artifact that is a git commit cannot be shown this way, since
nothing the publisher signed names the commit.

Who the description is by is said whether or not the origin is shown, and
only from what is signed: `publisher` when a build of the source repository
signed the manifest, `curator` when an attestor the project's policy trusts
signed it in that role, and `unknown` otherwise. A manifest's own words about
who wrote it are not read. Saying it changes nothing else: not whether the
origin is shown, not a level, not which block is chosen.
The publisher comes first: where a build of the source repository signed
the manifest, in the statement that shows the origin or in one of its own,
the description is the publisher's and `verify` does not warn
`described-by-curator`, even when a curator is what shows the origin.

`bricsen search` and `bricsen describe` say who described a block whatever
the policy trusts, and `describe` lists every curator with whether the
policy trusts them. See [Looking through the index](docs/search.md).

`resolve` and the MCP server's `describe` and `resolve` say whether the
origin is shown, who the description is by, and what is missing when it is
not shown. `verify` says who the description is by in `origin-not-shown`
too. This is told apart
from the claims on purpose. It backs no claim, raises no level, and does not
change the order blocks are ranked in.

`verify` acts on it. A block whose origin is not shown fails under
`trusted-only` and warns under the other two levels. So under `trusted-only`
`resolve`, `update` and the MCP server do not choose such a block: they list
it with what is missing, take the next block that can pass, and choose
nothing when there is none. `-pick` cannot bring it back. Give `verify` the
provenance bundles with `-attestations`, as for signed attestations.

Only the statement's subjects and its certificate are read, never its
predicate. The build is taken to belong to a repository when the certificate
names that repository as the source, or when GitHub Actions issued the
certificate and the workflow sits in the repository.

## Publishing a block

A publisher keeps its manifest in its own repository, at `bricsen/block.yaml`,
and releases it with the code. The commit and the archive's digest are
placeholders of zeros there, since a manifest names the commit it is released
from. The release fills them in and signs the manifest and the archive in one
statement, which is what shows a block's origin.

`bricsen check` checks a manifest by itself, before it is in any index:

```
bricsen check bricsen/block.yaml
bricsen check -release -commit COMMIT -version VERSION -file NAME-VERSION.tar.gz=URL dist/block.yaml
```

It applies the schema, the term lists and the rules that tie claims
together, and notes what will limit the block: every claim asserted, an
audited claim that lists no audit. With `-release` a placeholder is an
error and the manifest must name the commit and version given, in its
source and in its git artifact. Each `-file` must be a file an artifact
pins by its digest and, when a URL follows it, an archive served from
exactly that address.

`skills/publish-block/` is a skill that has a coding agent do the whole
setup in a publisher's repository: draft the manifest from what the
repository can show, add the release workflow, and check the result. Copy
the folder into the repository's `.claude/skills/`, or into
`~/.claude/skills/`, and ask the agent to publish the repository to
Bricsen. The skill claims a level only where it finds the evidence for it,
and it never tags, pushes or releases: a release signs in a public log, so
that step is the maintainer's.

## Re-running proofs

A publisher's "proven" is its own word until someone else runs the proof.
`scripts/rerun.py` does that for one block: it downloads the release archive
the manifest pins, checks its digest, unpacks it, and runs each proven
claim's `reproduce` steps there. It writes down which claims it reproduced.

```
scripts/rerun.py index/pruvo-json/0.1.1/block.yaml --work /tmp/rerun --out result.json
```

Those steps are commands the publisher wrote, so run them only where they can
do no harm. The workflow `.github/workflows/attest.yml` runs them in a job
that holds no secrets, can only read this repository and has no signing
identity. Two other jobs, which run nothing from a manifest or an archive,
write the attestation with `bricsen attest`. They go on for a block only when
GitHub records that the block's own re-run job succeeded, because a job that
runs one publisher's commands cannot change how another job ended, and they
read the result as data that must agree with the index. One writes the
attestation unsigned on every run. The other signs it
with Sigstore, and runs only when someone starts the workflow by hand on
`main` and asks for a signature, because a signature's log entry is public
and permanent. Such a run can be started for one block, by its name and
version, and then re-runs and signs nothing else. The signed bundle is kept with the run. Nothing is written
back to the repository by the workflow: a signed bundle is added to `signed/`
by a pull request, like any other change. A project that trusts this
workflow, as the example policy does, then sees the block's proven claims as
proven first-hand.

## Blocks that Bricsen described

Some blocks in the index were described by Bricsen, from their projects' public
documents, because their publishers do not write Bricsen manifests. Each such
manifest says so in its first lines, and `scripts/described.txt` lists them.

The workflow `.github/workflows/describe.yml` writes a statement about each in
the role of `curator`. It says what Bricsen did and no more: it read the
documents a claim rests on, such as an audit report, and checked the manifest's
words against them. Bricsen audited, fuzzed and tested nothing itself, so the
basis is `recorded`, and a policy that asks for first-hand evidence is not met
by it. A claim stated as proven is left out, because Bricsen ran no proof. As
in `attest.yml`, the statements are written unsigned on every run, signed only
when someone starts the workflow by hand on `main` and asks for it, and added
to `signed/` by a pull request, as `NAME-VERSION.curator.sigstore.json`.

A description that turns out wrong is corrected in place, with a line in its
first lines that says what changed and when. A statement names the exact
manifest it is about, so the corrected one needs a new signature: start the
workflow with `block` set to that `NAME@VERSION`, which signs it alone. Until
its bundle is in `signed/` the block's claims count as asserted. A lockfile
that names a registry index keeps the earlier wording, since that index never
changes. Against the new index `verify` fails it with `manifest-changed`, and
`bricsen update` moves it over and drops what it had accepted for the block,
so that the project reads the corrected hazards again.

It is a separate workflow file so that a policy can tell the two apart. The
example policy trusts `attest.yml` for proofs it re-ran and `describe.yml` for
audited, fuzzed and tested, so a project can keep one and drop the other.

## Attesting

`bricsen attest` writes what an attestor found about a block's claims. It takes the artifact and
the manifest digest from the index, so neither is typed by hand, and it refuses a claim the block
does not make:

```
bricsen attest -index index -block pruvo-json@0.1.1 -role re-runner \
  -artifact sha256:af5d6c5a14544cd9e8f03a53e11960506c1a1e265f966fc9a11a996cf0fe7a0a \
  -confirm json-parse-exact=proven -dispute json-termination \
  -evidence ci-run=https://github.com/OWNER/REPO/actions/runs/ID -expires 2028-01-12
```

That prints the statement unsigned, to look at. Adding `-sign -out FILE.sigstore.json` signs it
with Sigstore: a certificate authority turns the signer's identity into a short-lived
certificate, and the signature goes into a transparency log. **With Sigstore's public services
that log entry, which names the signer, is public and cannot be removed**, so signing never
happens unless `-sign` is given. The identity comes from the GitHub Actions job it runs in (the
job needs the `id-token: write` permission), or from a token in `SIGSTORE_ID_TOKEN`.

After signing, the bundle is read back exactly as `bricsen verify` reads it. The tests of
signing use a throwaway certificate authority, so they leave nothing in a public log. The
bundles in `signed/` were signed with Sigstore's public services, and the tests check those
signatures against a copy of Sigstore's public root.

## Withdrawing

Three things can be taken back, each by a signed statement in the same
format as any attestation. Nothing is deleted: the index keeps every version
it ever published, and a statement that takes something back is added
beside what it is about.

| What | How it is said | Whose word counts |
|---|---|---|
| A block version | `block: {name: ..., version: ..., verdict: withdrawn, reason: ...}` in the statement, written by `bricsen attest -withdraw-block "WHY"` | A build of the block's own source repository, for every project. An attestor the project's policy trusts, for that project |
| One claim | `verdict: withdrawn` or `disputed` for the claim, written by `-withdraw CLAIM` or `-dispute CLAIM` | The same two. From the publisher's build it counts for every project, whether or not the policy trusts the publisher for anything |
| An attestation | A newer statement by the same signer. Each signer's newest word on a claim is the one that counts | Its signer |

Taking away needs less trust than giving. A project believes a publisher that
says "do not use this" about its own block without having chosen to trust
that publisher's praise of it. Nobody else can withdraw a block for a
project unless the project's policy names them, so a stranger cannot take a
block out of anyone's build.

A word on a block version names the block and the version, and is matched
by them. A registry can word a version's manifest anew, and a withdrawal
signed after that still reaches a project that pinned the earlier wording.

Every build of the block's source repository can withdraw the block as its
publisher, whichever workflow, branch or tag it ran from. Restoring it takes
more: only the workflow that withdrew a block can restore it, from any branch
or tag, since a release usually runs from a tag of its own. So a job that
someone with less say over the repository can change cannot bring back a
version its release workflow withdrew.

A withdrawal is undone only by the signer who made it, with
`bricsen attest -restore-block`. Of two words from one signer on one day the
withdrawal counts. Nothing that is taken back lapses on an `expires` date, be it a block
version or a claim withdrawn or disputed: the date is for what a statement
confirms.

What each command does:

| | `trusted-only` | `trusted-preferred` | `open` |
|---|---|---|---|
| `verify`, a pinned block version is withdrawn (`block-withdrawn`) | fails | fails | warns |
| `verify`, the publisher took back a claim the project relies on (`claim-withdrawn`) | fails | warns | warns |
| `verify`, a trusted attestor disputes such a claim (`claim-disputed`), or its backing is gone (`claim-weakened`) | fails | warns | warns |
| `resolve` and the MCP server | never choose a withdrawn version, by the rule or by `-pick`, and list it with the reason. A block with a claim its publisher took back does not meet the policy | | |
| `update` | chooses again, so it moves off a withdrawn version to the next block that qualifies, says why, and stops for a decision when there is none | | |

### Learning of it with a pinned index

A lockfile names the exact index its blocks were chosen from, and that index
never changes. So `verify` also looks at the newest index of the same
registry and reads from it only what takes something away: a block
withdrawn or restored, a claim disputed or withdrawn. A confirmation found
there gives no level. It only undoes what the same signer took away in the
news before it, which leaves the pinned index's own word standing. The
choice is still replayed from the pinned index alone. The build of an unchanged project can therefore start to fail on the
day a block it uses is withdrawn, which is the point.

`resolve` and the MCP server choose from the index they are given. When the
registry has a newer one, they read the same news, and stop when the block
the rule chooses was withdrawn since: they do not take it, and do not take
the next one in its place, because `verify` replays the choice from the
pinned index alone. Choose from the newest index, or run `bricsen update`.

The newest index is the one the registry's `latest` tag names. A registry
that publishes under other tags has to keep `latest` current, or name the
tag: `verify -news oci://REGISTRY/NAME:TAG`, and for `resolve` and the
server `-index oci://REGISTRY/NAME:TAG`.

`-news` names another place to look, a registry index or a folder of signed
bundles, and `-news off` turns it off. When the registry cannot be reached,
`verify` goes on and warns `news-not-checked`. Reading attestations from
another place with `-attestations` does not turn the look for news off. An
index read from a folder has no registry to ask, so give `-news` there.

A copy of `bricsen` from before this format does not know the `block` field.
It sets such a statement aside as off schema, and so does not see the
withdrawal.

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
