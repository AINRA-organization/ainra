<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# Verifying an AINRA release

You don't have to trust whoever published a release. With the release files and our public key you can check who signed
it, that every file is the one that was signed, and what built it. You can also rebuild the conformance corpus from the
tagged source and see that it comes out **byte-for-byte** the same.

Every published release directory contains:

| File | What it is |
|---|---|
| `ainra-<version>-<host-target>` | the reference `ainra` CLI, release build, for the build host |
| `ainra-vectors-<version>.tar.gz` | the CC0 conformance corpus + `MANIFEST.sha256` (platform-independent, reproducible) |
| `MANIFEST.sha256` | the reproducibility manifest (regenerable with `make repro`) |
| `provenance.json` | SLSA-style build provenance: source commit, toolchain, artifact digests, the repro claim |
| `sbom.json` | CycloneDX bill of materials with every locked crate and Node dependency, from the real lockfiles |
| `SHA256SUMS` | SHA-256 of every artifact above (**this is the file that is signed**) |
| `SHA256SUMS.sig` | the SSH (Ed25519) signature over `SHA256SUMS` |
| `allowed_signers` | the signer identity + public key, for `ssh-keygen -Y verify` |

We sign releases with an **SSH Ed25519** key. AINRA uses Ed25519 anyway, and you need only one small public key to check
a signature, so there are no key servers or certificates to deal with (D-042). The private key is kept **offline** and is
never in the repository or in CI. The public key and its fingerprint are in the repository at
`release/allowed_signers` / `release/ainra-release.pub` and on the Foundation page of the site.

> **Pinned key fingerprint:** `SHA256:V1ZbCNdPDEe5plpYq07dGCsoensF4Q+MPPQQkcj5pi4` (principal `release@ainra.org`).
> Compare it with one you got from another place before you trust a download.

## Step 0: check the tag

Release tags (`vX.Y.Z`) are signed with a second SSH Ed25519 key, the maintainer's tag key, which is a different one from the offline key above. Its
public half is in `release/tag_signers`, and its fingerprint is
`SHA256:xMs+HR4wHqKjK0JT2w+CrR/UTl5ZUK36cXqQt4mz9Us` (principal `dev@ainra.local`). From any clone, with no other setup:

```sh
git -c gpg.ssh.allowedSignersFile=release/tag_signers verify-tag v0.5.0
# Good "git" signature for dev@ainra.local with ED25519 key SHA256:xMs+HR4w…
```

Until 2026-11-02 we hadn't published that key, so only the maintainer could verify the tags. GitHub doesn't know the key
and still shows them as unverified. We checked v0.2.0, v0.4.1 and v0.5.0 from a fresh clone of the public repository.

## Step 1: check the signature

```sh
ssh-keygen -Y verify -f allowed_signers -I release@ainra.org -n file -s SHA256SUMS.sig < SHA256SUMS
```
Real output (this release tooling, over a v0.2.0 artifact set):
```
Good "file" signature for release@ainra.org with ED25519 key SHA256:V1ZbCNdPDEe5plpYq07dGCsoensF4Q+MPPQQkcj5pi4
```
This fails if the key is wrong or if somebody changed `SHA256SUMS` or the `.sig`. It tells you *who* signed. Step 4 is
the stronger check.

## Step 2: check the files

```sh
sha256sum --check SHA256SUMS
```
Every line must print `OK`. `SHA256SUMS` has the hash of each file, including `provenance.json` and `sbom.json`, so the one
signature from step 1 covers the whole release.

## Step 3: see what built it (provenance and SBOM)

```sh
node -e 'const p=require("./provenance.json");console.log("commit",p.predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit);console.log("toolchain",JSON.stringify(p.predicate.toolchain))'
```
Real output:
```
commit a2a0d72edabd…
toolchain {"rust":"1.96.1","rustc":"rustc 1.96.1 (31fca3adb 2026-06-26)","cargo":"cargo 1.96.1 (356927216 2026-06-26)","node":"v26.4.0"}
```
`sbom.json` lists every dependency with a `purl` (e.g. `pkg:npm/@noble/post-quantum@0.2.0`, `pkg:cargo/<crate>@<ver>`
with its SHA-256). It comes from `Cargo.lock` and the Node manifests. For v0.2.0 that was 128 components, 120 from cargo and
8 from npm.

## Step 4: rebuild it byte-for-byte from source

For this check you don't have to trust the person who built the release. Clone the **tagged** source and make the
manifest again:

```sh
git clone --branch <version> https://github.com/AINRA-organization/ainra && cd ainra
make repro                                     # rebuilds MANIFEST.sha256 from source, byte-identical ×2
tar -xzf /path/to/ainra-vectors-<version>.tar.gz   # the released corpus
diff <(sort MANIFEST.sha256) <(sort ./MANIFEST.sha256)   # released manifest == rebuilt-from-source manifest
```
If the last `diff` prints nothing, the released conformance corpus is exactly what the source produces. The manifest
holds the passport, delta and directory vectors and the samples. For our other vectors `make vectors-check` only
compares the verdicts of the committed files. The program `ainra-<version>-<host-target>`
is not in the manifest, and we can't promise yet that your own build of it comes out the same to the byte. For v0.2.0
you can see our own run of `make repro` in `docs/releases/v0.2.0-board.md`, under "reproducibility → artifacts rebuild byte-exact".

## Verifying a platform release (from the releases page)

For each `vX.Y.Z` tag our CI drafts a release (`.github/workflows/release.yml`). It builds the files again from the tagged
source and attaches the CLI, the CC0 corpus, `MANIFEST.sha256`,
`provenance.json`, `sbom.json`, and the unsigned `SHA256SUMS`. The **maintainer then signs it offline and adds the signature**, so the
release key never enters CI (D-042). A published release has a `SHA256SUMS.sig`, and you verify it as above:

```sh
# 1. fetch a release's assets
gh release download <version> -R AINRA-organization/ainra
# 2. run steps 1-4 above against them: signature, manifest, provenance/SBOM, then the strong rebuild.
```

If `SHA256SUMS.sig` is missing, the release is still a **draft** and the maintainer hasn't signed it yet. You can already
rebuild it, but don't treat it as signed.

## Making a signed release (for the maintainer)

`make release VERSION=vX.Y.Z` runs the gates, writes `dist/` with the CLI + corpus + `MANIFEST.sha256` + `provenance.json`
+ `sbom.json` + `SHA256SUMS`. If the offline release key is there (`AINRA_RELEASE_KEY=<path>`, default
`.release-key/ainra-release`), it also signs `SHA256SUMS` with `ssh-keygen -Y`. If not, it prints the command for signing
offline. The maintainer creates the tag and publishes the release by hand (see `RELEASING.md`).
