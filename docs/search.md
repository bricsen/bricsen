# Looking through the index

`bricsen search` lists the blocks in the index and `bricsen describe` shows one. They give a
person what the MCP server's `search` and `describe` give an agent: both run the same code, and
`-json` prints the very answer an agent gets.

With no `-index` they read the public index, `oci://ghcr.io/bricsen/index`. Neither needs a
project. Without a `bricsen.policy.yaml` nobody's signature is trusted, so every level reads
`asserted`, and the commands say so. Pass `-policy` to see what a project's policy makes of the
blocks.

## Search

```bash
bricsen search                               # every block
bricsen search tls                           # words, all of which must appear
bricsen search -capability serialization.    # by what a block does
bricsen search -described-by publisher       # only blocks their own project described
```

Every word and flag narrows the list: `-capability`, `-used-for`, `-language`, `-target`,
`-kind` and `-described-by`. Each row gives the block, its version and kind, who described it,
the best level a signer the policy trusts backs, and its summary. The order is by name and means
nothing: `bricsen resolve` is what chooses a block.

## Who described a block

Every block has a `block.yaml` that describes it. Who wrote it is read from signed files alone,
never from the manifest's own words:

- **its publisher**: a build of the block's own source repository signed the manifest. Its
  claims are the publisher's.
- **curator**: someone else wrote the manifest and signed, in the role of curator, that it is
  theirs. The block's project has not agreed to its claims. The blocks Bricsen described itself
  read `curator bricsen/bricsen`.
- **not known**: nothing signed says.

This asks no policy: a curator is named whether or not the project trusts them. Whether it does
is in `describe`. Only a curator the policy trusts counts toward a block's origin or a claim's
level.

## Describe

```bash
bricsen describe rustls
bricsen describe pruvo-json@0.1.1 -policy bricsen.policy.yaml
```

It shows the block's summary, who described it, every curator who stands behind the manifest
with whether the policy trusts them and until when their statement holds, whether the origin of
the files is shown, what each claim is worth under the policy, and what a caller must see to
itself. `-json` adds the manifest whole.
