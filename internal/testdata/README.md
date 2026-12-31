# Test data

A frozen index of one block, with a policy, a lockfile and an unsigned
attestation that go with it. The Go tests read these and not the repository's
own `index/` and `examples/`, so that adding or replacing a block does not
change what a test sees.

The manifest was written by hand from an early draft of Pruvo's JSON parser
claims. It describes no release. Do not use it for anything but tests.

`scripts/validate.py` does not read this folder. The Go tests fail if a
digest here stops matching its file.

`sigstore/trusted_root.json` is a copy of Sigstore's public trusted root, taken
on 2026-12-31 from `targets/trusted_root.json` in
github.com/sigstore/root-signing. With it the tests check the real signatures
in `provenance/` without the network. It was not fetched through Sigstore's
update framework, which is what the tool itself uses, so treat it as test
data only.
