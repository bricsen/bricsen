---
name: publish-block
description: Set up a repository to publish itself as a Bricsen block. Drafts block.yaml from what the repository can show, adds a release workflow that signs it with the release, and checks the result. Use when a maintainer asks to publish to Bricsen, to write or update a block.yaml, or to add Bricsen signing to a release.
---

# Publish a repository as a Bricsen block

Bricsen is a registry of building blocks that agents choose from. A block's
publisher describes it in one file, `block.yaml`: what it does, what is
established about it and how, and where it stops. Projects decide what to
rely on from that file, so its worth is that every line in it is true.

You are helping the maintainer of a repository write that file and release
it. Your job has four parts, in this order:

1. Draft `bricsen/block.yaml` from what the repository holds.
2. Add a release workflow that fills in the commit and digest, signs the
   manifest together with the release archive, and attaches all three files
   to the release.
3. Check the result with `bricsen check`.
4. Tell the maintainer what you claimed, at what level, why, and what you
   left out.

The format is Bricsen's. Read the schema before you write, since it is the
authority and this skill is only a guide to it:

- `spec/manifest.schema.json`: every field, with a description
- `spec/capabilities.yaml`, `spec/uses.yaml`, `spec/trusted-terms.yaml`: the
  only terms those three fields may use
- `index/pruvo-json/0.1.1/block.yaml`: a real manifest

They are in <https://github.com/bricsen/bricsen>. Clone it beside the
repository you work on, never inside it, and build the tool from it:

```
git clone https://github.com/bricsen/bricsen ../bricsen
(cd ../bricsen && go build -o /tmp/bricsen ./cmd/bricsen)
```

## Before you start

The repository must be public on GitHub. A release from a private repository
is not signed through the public log, so no project could check it, and
nobody outside could download the archive. The release workflow stops at its
first step in a private repository. If the repository is private, tell the
maintainer and go no further than the draft.

## What you must not do

- **Do not claim more than the repository shows.** The rules for each level
  are below. When you are unsure between two levels, use the lower one. A
  claim that turns out to be too strong is disputed in public by whoever
  checks it, and that costs the publisher more than a modest claim does.
- **Do not write "secure", "safe", "verified", "robust" or "production
  ready" as a claim.** A claim names one property and what it is measured
  against.
- **Do not invent a term.** If no capability in `spec/capabilities.yaml`
  says what the block does, stop and tell the maintainer: a new term is a
  pull request to Bricsen, and the block cannot be listed before it.
- **Do not push, tag, release, or open a pull request anywhere** unless the
  maintainer asks you to in this conversation. The release workflow signs
  through Sigstore's public log. An entry there names the repository and can
  never be removed, so the first release is the maintainer's to start.
- **Do not copy a level from the README.** "Fuzzed" or "audited" in a README
  is the publisher's word. Find the harness, the job, the report.

## 1. Draft the manifest

Put it at `bricsen/block.yaml`. Start from `template.block.yaml` in this
skill's folder.

### The block

- `name`: lower-case words joined by hyphens. Use the name people install it
  by. `version`: the version about to be released, without a leading `v`.
  Ask the maintainer which that is when the repository does not say.
- `maturity`: what the project itself says. Before 1.0, or when the README
  says the interface may change, it is `pre-release`.
- `summary` (160 characters at most) and `solves`: plain words. `solves`
  names the problem a project has, not the features of the block. Search
  matches on both.
- `capabilities`: what the block does. Take every term that fits and none
  that only nearly fits. `used_for` says where it fits, and is optional.
- `deployment.targets`: where the block can run. A library with no needs
  beyond its language's runtime runs in both `container` and `microvm`. List
  under `requires` anything it needs around it: kernel features, ports,
  other services, cgo and a C library.

### Source and artifacts

- `source.repo` is the repository's public address. `source.commit` is the
  placeholder of forty zeros; the release fills it in.
- List the release archive first, as `type: archive`, with the address the
  release will serve it from and the placeholder digest. List the commit as
  a second artifact of `type: git`, again with the placeholder.
- A block that is a container image is listed as `type: oci-image` with its
  registry reference and digest. See "Container images" below.

The archive matters. It gives the release's signature a file to cover
beside the manifest, and it gives whoever re-runs a proof or an audit one
exact download. What shows a project where the block came from is the
publisher's own build signing the manifest, which the release workflow in
step 2 does.

### Claims

Write a claim for each property a project would choose this block for, and
that you can state as one sentence someone could check. Five good claims are
worth more than twenty. For each:

- `subjects`: the functions, binaries or images it is about, by their full
  names. Never the whole package.
- `kind`: `functional` (it does what a standard or specification says),
  `safety` (no crash, no hang, no memory error), `resource` (bounded time or
  memory), `security` (a named property against a named attacker),
  `compatibility` (it agrees with a version of a standard, or with another
  implementation).
- `statement`: the property and what it is measured against. "Accepts every
  document in the valid set of toml-test 1.5.0 and rejects every one in its
  invalid set" is checkable. "Fully TOML compliant" is not.
- `evidence`: one level, by the rules below.
- `capabilities` and `extent`: when the evidence covers one capability, name
  it. When it covers one part of what the block does there, such as one
  function of several, one algorithm, or one processor, set `extent: part`
  and name the part in the statement. A claim about a part is shown to
  projects and does not set the block's level, which is the honest outcome.
- `conditions`: what must hold for the claim to be true. For each, say who
  sees to it: `always` (no caller can break it), `run-time` (the subject
  refuses the call), or `caller` (nothing checks it). Look for them in doc
  comments: "must not be called concurrently", "the caller must close",
  "input must be valid UTF-8". A condition left to the caller is shown to
  every project that picks the block, and the project has to accept it.
- `trusted`: what the claim still rests on, from the term list. A claim from
  tests or fuzzing rests on `test-harness`.
- `refs`: the standard the claim names, and the files in the repository that
  back it, so that a reader can go and look.

### Which level a claim may have

Take each level only when you have found everything in its row, in the
repository or at an address you opened. Reading is enough for `tested` and
`fuzzed`: you do not have to run the project's tests yourself. Write down what you found for each
claim as you go. You will give that list to the maintainer.

| Level | You must have found | Otherwise |
|---|---|---|
| `proven` | A machine-checked proof of this very property, in the repository, and the commands that re-run it. You ran them, or a workflow in the repository runs them and you saw it pass at this commit. | The property is not proven. Tests of it make it `tested`. |
| `audited` | A published report by someone other than the authors, which you opened and read, that covers this property. | `asserted`, with the hearsay left out. |
| `fuzzed` | A fuzzing harness for the subject, and a record that it runs at length and keeps running: an OSS-Fuzz project that builds this repository, or a scheduled workflow. Or differential tests against an independent implementation. | A harness that only exists, or runs its seeds as a unit test, is `tested`. |
| `tested` | Tests that check the statement itself, in the repository, which a workflow runs on every change. | `asserted`. |
| `asserted` | Nothing beyond the publisher's word. | |

More rules for the upper levels:

- **`proven`** needs `proof.tool` with its version, `proof.reproduce` with
  commands that start in the root of the repository at the released commit
  and each exit with 0, `proof.platform`, and an honest `trusted` list. A
  proof is against a specification, so `specification` is nearly always
  trusted, and `review.spec_review` says whether anyone compared that
  specification with the standard. Others will run the `reproduce` commands
  on their own machines. Commands that need a secret, or a tool that cannot
  be installed from the repository, make the claim unreproducible.
- **`audited`** lists each audit under `review.audits`, with `report`, `by`,
  the dates, and `covers`: the version or commit the report says it looked
  at, exactly as the report names it. Do not write the version being
  released there unless the report does. An audit of an older version is
  still worth listing. Bricsen then tells projects that the audit is of
  other code, and they decide. Fill in `scope` and `findings` from the
  report, including whether the findings were fixed in this version.
- **`fuzzed`**: put the address of the OSS-Fuzz project or the workflow file
  in `refs`. Fuzzing finds crashes and hangs. It backs a `safety` claim
  about the fuzzed function, and backs a `functional` claim only when the
  harness compares results with something.
- **`tested`**: a conformance suite backs a claim about what the suite
  covers, at the suite's version. Name both. If the tests skip cases, the
  statement says so or a limitation does.

A project may trust nobody for a level. Under such a policy an `asserted`
claim counts for nothing and a `tested` one counts only once an attestor the
project trusts confirms it. That is how it should be. Do not raise a level
to make the block easier to choose.

### Limitations

`limitations` is required, and an empty list is a statement that you looked
and found none. Look in the README's caveats, the documentation of each
subject, open issues labelled as bugs or security, and the changelog. Give
each a `kind`:

- `hazard`: a caller can come to harm without knowing it. Data silently
  dropped, input accepted that the standard forbids, unbounded memory on
  hostile input, a default that is unsafe. Say in `caller_must` what the
  code around the block has to do. Every project is shown each hazard and
  must accept it, so write hazards carefully and do not leave one out.
- `scope`: the standard has it and the block does not.
- `behavior`: a choice callers may not expect.
- `missing`: a feature that does not exist.
- `unproven`: a property nothing is claimed about, which a reader might
  otherwise assume. A parser with no resource claim has an `unproven`
  limitation about time and memory on hostile input.

## 2. Add the release workflow

Copy `release-workflow.yml` from this skill's folder to
`.github/workflows/bricsen-release.yml` and fill in the two values at the
top, `BLOCK` and `BRICSEN_COMMIT`. If the repository already has a release workflow, add the steps to it
instead and keep its own. The steps must stay in one job, because the
signature has to cover the archive and the manifest together.

What it does when a version tag is pushed:

1. Builds the archive from the tagged commit.
2. Copies `bricsen/block.yaml`, puts the commit and the archive's digest in
   place of the placeholders, and runs `bricsen check -release` on the copy.
3. Signs one build provenance statement for the archive and that
   `block.yaml` together. This is what shows a project that the description
   and the files came from the same build in the publisher's own repository.
4. Attaches the archive, `block.yaml` and the signature bundle
   (`NAME-VERSION.sigstore.json`) to the release. It makes the release, or
   adds the files to one the maintainer made by hand for that tag.

Before any of that it stops if the repository is private or the release
already has these files, so that nothing is signed for a release that
cannot be finished.

Pin `bricsen` in the workflow to a commit, never to a branch. Take the
current one with `git ls-remote https://github.com/bricsen/bricsen main`.

The released `block.yaml` is the one that counts. The index holds it byte
for byte, so nothing may reformat it after the signature.

### Container images

For a block that is an image, the workflow builds and pushes the image
first, lists it as `type: oci-image` with the digest the push returned, and
signs the manifest and the image in one statement by passing both to the
attestation step as checksums. A git commit and an image tag are not pins.
Only the digest is. The workflow's fill-in step puts the archive's digest
in place of the one placeholder digest and stops when it finds more than
one. So add a step before it that writes the image's own digest into the
manifest, in place of a marker of your own choosing, and never give two
artifacts the placeholder of zeros.

## 3. Check

```
/tmp/bricsen check bricsen/block.yaml
```

It checks the file against the schema, the term lists and the rules that
tie claims together, and prints notes about what will limit the block:
every claim asserted, an audited claim with no audit listed. Fix every error. Read every note and either fix its cause
or tell the maintainer about it.

Then rehearse the release locally, without tagging or pushing anything.
Commit the two files first, on a branch of your own, since the archive is
built from a commit. Build the archive as the workflow does, fill in a copy
of the manifest, and run the check as the workflow will:

```
commit="$(git rev-parse HEAD)"
mkdir -p /tmp/dist
git archive --format=tar.gz --prefix=NAME-VERSION/ -o /tmp/dist/NAME-VERSION.tar.gz "$commit"
digest="sha256:$(sha256sum /tmp/dist/NAME-VERSION.tar.gz | cut -d' ' -f1)"
sed -e "s/sha256:0\{64\}/$digest/" -e "s/0\{40\}/$commit/g" bricsen/block.yaml > /tmp/dist/block.yaml
/tmp/bricsen check -release -commit "$commit" -version VERSION \
  -file /tmp/dist/NAME-VERSION.tar.gz=ARCHIVE-ADDRESS /tmp/dist/block.yaml
```

ARCHIVE-ADDRESS is the `url` of the archive in the manifest. The commit the
maintainer tags will differ from this one, and so will the digest. The
rehearsal shows that the steps work, not what the release will hold.

To see the block as a project's agent will, put the filled-in copy in a
scratch index and ask for it:

```
mkdir -p /tmp/idx/NAME/VERSION && cp /tmp/dist/block.yaml /tmp/idx/NAME/VERSION/
/tmp/bricsen resolve -index /tmp/idx -policy ../bricsen/examples/bricsen.policy.yaml \
  -capability CAPABILITY
```

A new block usually does not meet the example policy: nobody that policy
trusts has confirmed its claims yet, so they count as `asserted`, and its
origin is not shown until a release is signed. That is expected. Read what
the output says is missing and make sure each item is one that a signed
release or an attestor would supply, not one the manifest got wrong. Read
the hazards and conditions it lists too. That list is what every project
will be asked to accept.

## 4. Report to the maintainer

Finish with a short account, in this order:

1. Each claim, its level, and the evidence you found for it, as a path or
   an address.
2. Anything the README or documentation says that you did **not** claim, or
   claimed at a lower level, and what evidence would raise it.
3. Each hazard and each condition left to the caller, since projects will
   be shown these.
4. What happens next, and that it is theirs to do: review the two files,
   merge them, and push a version tag, which signs in a public log for
   good. Once a release exists, the block is listed by a pull request to
   <https://github.com/bricsen/bricsen> that adds the released `block.yaml`
   unchanged at `index/NAME/VERSION/block.yaml` and the bundle at
   `signed/NAME-VERSION.sigstore.json`.

## After the first release

When the maintainer has pushed the tag and the workflow has passed, check
what it published, as a project will see it. Download the released
`block.yaml` and the bundle, put them in a scratch index, and ask for the
block with the signature read:

```
base=https://github.com/OWNER/REPO/releases/download/vVERSION
mkdir -p /tmp/rel/index/NAME/VERSION /tmp/rel/signed
curl -fsSL -o /tmp/rel/index/NAME/VERSION/block.yaml "$base/block.yaml"
curl -fsSL -o /tmp/rel/signed/NAME-VERSION.sigstore.json "$base/NAME-VERSION.sigstore.json"
/tmp/bricsen resolve -index /tmp/rel/index -attestations /tmp/rel/signed \
  -policy ../bricsen/examples/bricsen.policy.yaml -capability CAPABILITY
```

The output must no longer say `origin not shown`. If it does, it says why:
read that line to the maintainer. Do not tag again to fix it. A release is
never replaced, so a fix is a new version.

If the workflow failed, read its log before anything else. A run that
failed before the signing step left nothing behind, and the maintainer can
delete the tag, fix the cause and tag again. A run that failed after it has
signed for that commit already, and the next attempt is a new version.

## Updating for a later release

Change `block.version` and the archive's address, and read every claim
again against the new code. Evidence does not carry over by itself: an
audit covers the version it covered, a proof has to pass at the new commit,
and a conformance suite may have a new version. Projects that pinned the
old version are shown each change in a claim, hazard or condition when they
move, and must accept the changed ones again.
