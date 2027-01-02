# How a block is chosen

Two agents that ask for the same thing must get the same block. So the agent does not choose:
`bricsen resolve` does, by the rule on this page, and the lockfile records enough to make the
same choice again.

**The same request, policy, index snapshot and date always give the same block.**

This page is the rule. `internal/resolve` implements it, and the cases in
`internal/resolve/resolve_test.go` have fixed answers that any other implementation must match.

## The four inputs

| Input | What it is |
|---|---|
| Request | The capabilities needed, and optionally languages, deployment targets and a kind |
| Policy | `bricsen.policy.yaml`: the trust level, the trusted attestors, the `require` rules and the `prefer` list |
| Index snapshot | Every manifest and every attestation file, identified by one digest (below) |
| Date | The day of the choice. Attestations start and expire, so the day matters |

Nothing else may affect the choice: not the order files are read in, not the time of day, not
which agent asks.

### A request is one need

One block must answer the whole request. A request for two capabilities is answered by one block
that has both, never by two blocks that have one each. A project with several needs makes
several requests, and each is resolved on its own.

- `capabilities`: the block must have every one.
- `languages`: the block must offer at least one of them. Left out: any language.
- `targets`: the block must support every one. Left out: any target.
- `kind`: the block must be of this kind. Left out: any kind.

### The index snapshot

The snapshot is the sha256 digest of a text with one line per file:

- `manifest sha256:…` for every `block.yaml` in the index
- `signed-attestation sha256:…` for every signed bundle offered, whether or not it verifies (a signed entry that links to nothing has no content to count and is left out)
- `unsigned-attestation sha256:…` for every attestation file offered unsigned

How a file was offered is part of its line: the same bytes count when read unsigned and are
refused when read as a signed bundle, so the two do not give the same index. Each file is read
once, and the bytes that were checked are the bytes the digest is of.

Each digest is of the file's bytes. The lines are sorted as bytes, repeats are dropped, and each
line ends with a newline. When revocations get a format, their files join as `revocation` lines.

When the manifests and the attestations all came from one index in a registry, the lockfile
also records where to fetch it again, as `selection.source`: the registry reference pinned by
its digest. The snapshot stays what identifies the index. The source only says where to find it,
and the same files read from a folder give the same snapshot.

Attestations are part of the snapshot because they change the order. Two people with the same
manifests and different attestations do not have the same index.

## The rule

**Step 1. Find the blocks that answer the request.** Every block version in the index whose
capabilities, languages, targets and kind fit the request, as above.

**Step 2. Leave out what can never be chosen.**

- A block whose publisher marks it `deprecated`.
- A block version that is withdrawn on the date: by a build of its own source repository, or by
  an attestor the policy trusts. Each such signer's newest statement about the manifest, issued by
  the date, is the one that counts, and of two from one day the withdrawal does. One signer whose
  word stands at `withdrawn` is enough. An override cannot bring such a block back.
- A block with no artifact pinned by a git commit or a digest.

**Step 3. Work out what each block is worth to this project**, for its first pinned artifact:

- Each claim's effective level, exactly as `bricsen verify` works it out: the highest level a
  trusted attestor confirms for this artifact and manifest on the date, never above what the
  publisher states, and `asserted` if a trusted attestor disputes the claim, or if a build of the
  block's own source repository has withdrawn or disputed it. A block with a claim taken back in
  either way does not meet the policy.
- Which claims count for a capability: those that are about it and about the whole of it. A claim
  is about the capabilities it lists in `capabilities`, or about all the block has when it lists
  none. A claim with `extent: part` holds for one part only, such as one function or one
  processor, and counts for no capability.
- For each capability, three levels from the claims that count for it: the best effective level
  (*trusted*), the best counting only attestors who did the work themselves (*first-hand*), and
  the best the publisher states (*stated*). Each is `asserted` when no claim counts.
- *Trusted level*, *first-hand level* and *stated level* of the block: the lowest of those over
  the capabilities of the request. A block is as good for a request as for the capability it
  covers least well.
- *Part level*: the best effective level among claims with `extent: part` that are about a
  capability of the request.
- The block *meets the policy* when no trusted attestor disputes any of its claims and, for every
  `require` rule and every capability of the block the rule matches, the capability's trusted
  level (or first-hand level, if the rule asks for first-hand) reaches the rule's minimum.

**Step 4. Apply the trust level.**

- `trusted-only`: leave out every block that does not meet the policy, and every block whose
  trusted level is `asserted`. Nobody the project trusts stands behind the whole of what was
  asked of those. Leave out as well every block whose origin is not shown for its first pinned
  artifact, exactly as `bricsen verify` works that out from the signed files of the snapshot:
  `verify` fails such a block under this level, so choosing it would write a lockfile that
  cannot pass. The next block in the order is chosen instead, and an override cannot bring the
  block back.
- `trusted-preferred` and `open`: keep them. A block whose origin is not shown is kept too, in
  the place the order gives it: origin does not change the order. They are ordered after every block that meets the
  policy, so one is chosen only when nothing better exists. Under `trusted-preferred` that
  choice comes with a warning.

**Step 5. Order what is left.** Compare two blocks line by line. The first line on which they
differ decides.

1. A block that meets the policy comes before one that does not.
2. A block named in the policy's `prefer` list comes before one that is not. Between two that
   are named, the one named earlier comes first.
3. The higher trusted level comes first, in the order proven, audited, fuzzed, tested, asserted.
4. The higher first-hand level comes first.
5. The higher stated level comes first.
6. The higher part level comes first.
7. `released` comes before `pre-release`.
8. The block with fewer capabilities beyond the request comes first.
9. The name that sorts first as bytes comes first.
10. The newer version comes first (below).

Lines 9 and 10 cannot tie, because a name and version identify one block. So the order is total,
and **the first block in it is the choice.**

### Which version is newer

- A version that follows Semantic Versioning 2.0.0 is newer than one that does not. A version
  follows it only when all of it does: `2.0.0-01` and `2.0.0-rc..1` do not.
- Two that follow it compare by its precedence rules, and a number is never too large to
  compare. Build metadata, the part after `+`, is not
  compared.
- Whatever is still tied compares as bytes, and the greater is the newer. This covers two
  versions that differ only in build metadata, and versions that do not follow Semantic
  Versioning.

### When nothing qualifies

`resolve` chooses nothing and exits with status 1. It lists the blocks that fit the request and
were left out, each with the reason. It never falls back to a weaker block on its own. The
project then relaxes the request, changes its policy, or records the dependency as unvetted.

## Why the order is this one

These are judgment calls. They can change while the format is `v0`.

- **Meeting the policy comes before preference.** A `prefer` list is for consistency across an
  organization. It should not be able to choose a block the policy's own rules reject while one
  that passes exists.
- **Preference comes before evidence.** Among blocks that all pass the policy, an organization's
  stated choice outweighs one block being backed at a higher level. Otherwise a preference
  would hold only until some other block gained an attestation, and choices would drift.
- **What trusted attestors back comes before what publishers state.** A publisher's word about
  itself is the weakest evidence, so it only separates blocks that are equal on everything a
  third party confirmed.
- **Version is last.** An older version that is attested beats a newer one that is not. A
  project gets the newest version only among versions that are otherwise equal.
- **A block's level comes from claims about the whole of a capability.** A proof of one function
  does not make a library proven, so a claim about a part never sets the level. It still breaks
  a tie between blocks that are otherwise equal on evidence, below everything a claim about the
  whole decides.
- **The weakest capability asked for decides.** A request for two capabilities is one need. A
  block that is proven for one and untested for the other is untested for that need.

## The record in the lockfile

Each block in `bricsen.lock` says how it was chosen:

```yaml
selection:
  request:
    capabilities: [serialization.json.parse]
    languages: [rust]
  rule: 2                # the version of this rule that chose
  index: sha256:…        # the snapshot
  accepted: sha256:…     # which signed files of it verified
  date: 2027-01-15
```

The policy's digest is already in the lockfile, so the record holds all four inputs.

### The rule has versions

The rule can change while the format is `v0`, and a change must not turn a lockfile that was
right into one that fails. So a record says which version of the rule made the choice, and
`bricsen verify` replays it by that version.

| Version | What it is |
|---|---|
| 1 | The rule before origin was part of it: under `trusted-only`, step 4 did not leave out a block whose origin is not shown. A record with no `rule` was made by it. |
| 2 | The rule on this page. |

`resolve` and `update` always choose by the newest version and record it. `update` moves an
older record to it. A record that names a version the tool does not know fails with
`selection-rule-unknown`, since the tool cannot say what that rule would choose.

A `bricsen` from before records had a version refuses a lockfile that has one: it reports the
field `rule` as not allowed and checks nothing. So the tool that verifies is upgraded first, in
CI and wherever else `verify` runs, and the tool that writes lockfiles after it. A newer tool
reads every older lockfile.

Naming an older version gains nothing. Version 1 could choose a block whose origin is not
shown, and `verify` fails that block under `trusted-only` whatever chose it.

### Which signed files counted

The snapshot names every signed file offered, whether or not it verified. Which of them verify
depends on the Sigstore trusted root they are checked against, and that is not part of the
snapshot. Two runs can so have one snapshot and still rank blocks differently: one accepts the
statement that backs a claim or shows an origin, and the other does not.

`accepted` makes that visible. It is the sha256 digest of a text with one line,
`accepted sha256:…`, for every signed file that verified, sorted, without repeats, each ended
by a newline. `verify` replays with the files it accepts itself and never passes a choice
because of what the record says was accepted. When its replay gives another block and its own
`accepted` differs from the record's, the `selection-mismatch` says that the two runs read the
signed files differently, and `verify` lists the files it ignored. The fix is to check with the
same trusted root as the run that chose.

The entry relies on the claims that earned the block its place. For each capability of the
request, and each capability of the block that a `require` rule matches, those are the claims
that count for it at its trusted level and at its first-hand level, which can be different
claims. When no trusted attestor backs any claim that counts for a capability, it relies on
those at the publisher's stated level for it. An entry written this way meets, in
`bricsen verify`, every rule the block met when it was chosen.

### Overrides

An agent or a person may take a different block than the rule chose. It has to be one of the
blocks left after step 4, and the record has to say so:

```yaml
selection:
  request: {capabilities: [serialization.json.parse]}
  index: sha256:…
  date: 2027-01-15
  override:
    instead_of: other-json@2.1.0     # what the rule chose, or "nothing"
    reason: We already run pruvo-json in two other services
```

`bricsen resolve -pick NAME@VERSION -reason "…"` writes this. There is no override without a
reason.

## What verify does with the record

| Case | Result |
|---|---|
| A block has no record | `no-selection-record`: a failure under `trusted-only`, a warning under `trusted-preferred` and `open` |
| A record names a version of the rule the tool does not know | Failure `selection-rule-unknown` |
| A record has an override | Warning `selection-overridden`, with the reason, under every trust level |
| The record's snapshot is the one verify was given | The choice is replayed, for the record's date |
| Replayed, and the rule chooses another block than the one locked, with no override | Failure `selection-mismatch` |
| Replayed, and an override's `instead_of` is not what the rule chooses | Failure `selection-mismatch` |
| Replayed, and an override takes a block that is not among those left after step 4 | Failure `selection-mismatch` |
| The record's snapshot is a different one | Not replayed. `selection-not-replayed`: a failure under `trusted-only`, a warning under `trusted-preferred` and `open` |
| The record's snapshot is a different one, and the record names as its `source` the very registry index verify read, signed files and all | Failure `selection-record-altered`: that index has one snapshot, so `resolve` did not write the record from it |

A replay uses the record's date, not today's. An attestation that has expired since does not
make an old choice wrong. Whether the block still holds up today is what the rest of `verify`
checks.

A choice made from an older snapshot is not replayed because the files it was made from are not
at hand. Nothing then shows that the rule chose the block, and a lockfile written by hand could
name any block of the index. So a project that takes only what it can trust does not take such a
choice: check against the index the choice was made from, which is what `verify` does by itself
for a lockfile that names a registry index, or make the choice again with `bricsen update`. Pinning the index to a commit, in the project or in CI, is what makes every choice
replayable.

## Choosing again from a newer index

`bricsen update` runs the rule again for every record in a lockfile, against another snapshot
or under a changed policy, and writes the new records with the new snapshot and date.

- A block is the same block only when its manifest's digest and its pinned artifact are both
  unchanged. Only then are `acknowledged_limitations`, `caller_ensures` and `met_by` kept, and
  only for claims the new entry still relies on. For any other block they are left out, and
  `verify` reports each hazard and condition until it is accepted again.
- `installed_elsewhere` is kept while the record is for a block of the same name, whatever
  changed in it: it says where the project gets the block, not which block it is. A block of
  another name starts without it.
- An override is kept when the block it takes is still among those left after step 4 and the
  rule still chooses the override's `instead_of`. It is dropped when the rule chooses the
  block itself. In every other case nothing is written.
- A `met_by` record is kept only for the claim and condition the old entry held it for. A
  condition of a claim the entry newly relies on is not accepted, even when a claim the
  project already goes through could meet it.
- Nothing is written either when no block qualifies for a record's request, or when two
  records would come to hold the same block. A block named with `-drop` is left out of the new
  lockfile, so that the rest can move and the block be chosen by hand afterwards.
- Under an unchanged policy, an entry whose record would differ only in its date is left as it
  is, with its old date. Under a changed policy every record is written with the new date,
  because a replay uses the record's date and the lockfile's policy.
- An entry with no record is left as it is under an unchanged policy. Under a changed policy
  nothing is written until it is dropped: the new policy's digest must not cover a choice that
  was not made under it.

## What still varies

- Two agents may turn the same plain-language goal into different capabilities. The rule starts
  at the request.
- The index changes. The same request next month may give a newer block, which is why the
  record names its snapshot.
- Which Sigstore trusted root was used to check signatures is not part of the snapshot.
