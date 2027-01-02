# Installing Bricsen

There are three ways to get the `bricsen` tool. All three give the same tool.

## Download a release

Each [release](https://github.com/bricsen/bricsen/releases) has one download for each platform:

| Platform | File |
|---|---|
| Linux, x86-64 | `bricsen-VERSION-linux-amd64.tar.gz` |
| Linux, Arm | `bricsen-VERSION-linux-arm64.tar.gz` |
| macOS, Apple silicon | `bricsen-VERSION-darwin-arm64.tar.gz` |
| macOS, Intel | `bricsen-VERSION-darwin-amd64.tar.gz` |
| Windows, x86-64 | `bricsen-VERSION-windows-amd64.zip` |
| Windows, Arm | `bricsen-VERSION-windows-arm64.zip` |

A download holds the program and the license. Unpack it, put `bricsen` (`bricsen.exe` on
Windows) somewhere on your `PATH`, and run `bricsen version`.

The program needs nothing else installed. It is not signed for Apple's or Microsoft's own
checks: macOS stops a copy downloaded with a browser until you allow it in System Settings,
under Privacy & Security, and Windows may ask before it runs one. A copy fetched with `curl`
is not stopped on macOS.

### Check a download

Beside the downloads a release has two more files. `bricsen-VERSION.sha256` lists the SHA-256
digest of each download:

```
sha256sum --check --ignore-missing bricsen-VERSION.sha256
```

On macOS the same check is `shasum -a 256 --check --ignore-missing bricsen-VERSION.sha256`.
On Windows, `Get-FileHash bricsen-VERSION-windows-amd64.zip -Algorithm SHA256` in PowerShell
prints the digest: compare it with that file's line in the list.

`bricsen-VERSION.sigstore.json` is one signed statement of build provenance that covers every
download. It shows that this repository's release workflow built the file, on GitHub's runners,
from the commit the release names. With [GitHub's command-line tool](https://cli.github.com):

```
gh attestation verify bricsen-VERSION-linux-amd64.tar.gz \
  --bundle bricsen-VERSION.sigstore.json \
  --repo bricsen/bricsen \
  --signer-workflow bricsen/bricsen/.github/workflows/release.yml \
  --source-digest COMMIT
```

`COMMIT` is the full commit the release's tag points to, which the release's notes also name.
Without it the check shows that the release workflow built the file, and not from which commit.

The file is an ordinary Sigstore bundle, so other Sigstore tools can check it too. The digest
list alone shows only that a download arrived whole. The signed statement is what shows where
it came from.

### Build the same bytes yourself

A release can be built again from its commit, and gives the same downloads byte for byte. It
needs Linux, or GNU's `tar` and coreutils elsewhere, since the script uses their options. It
also needs the version of Go that `go.mod` names, and `git`, `gzip` and `zip`:

```
git clone https://github.com/bricsen/bricsen && cd bricsen
git checkout vVERSION
scripts/release.sh /tmp/bricsen-release
```

Compare `/tmp/bricsen-release/bricsen-VERSION.sha256` with the release's.

## Install with Go

```
go install github.com/bricsen/bricsen/cmd/bricsen@vVERSION
```

`@latest` gives the newest release, and `@main` the source as it is today.

## Build from a clone

```
go build -o bricsen ./cmd/bricsen
```

## In a GitHub workflow

A workflow needs no install: [the GitHub Action](../README.md#in-a-projects-workflow) builds
the tool from the version of the action the workflow names.

## For maintainers: making a release

1. In one pull request, raise `Version` in `cmd/bricsen/version.go`, write what changed in
   `docs/releases/VERSION.md`, and name the new version in the README. Merge it.
2. Wait for CI to pass on that commit of `main`.
3. Start the workflow "Release" by hand on `main`, with `publish` ticked.

The workflow builds every download, builds them a second time to see that the bytes agree,
runs each on its own system, signs them, and creates the release and its tag `vVERSION`. It
refuses a version that already has a tag or has no notes, and puts the notes in the release. Without `publish` it stops before signing, which is
how to try it. A signature goes into Sigstore's public log and cannot be removed, and a
published tag should never move, since projects pin it.
