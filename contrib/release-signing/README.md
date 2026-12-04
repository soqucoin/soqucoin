Release signing
===============

Each node release from v2.7.0 on carries `SHA256SUMS.asc`, a detached OpenPGP
signature over the release's `SHA256SUMS`, made with the Soqucoin release key.

The release key
---------------

- Public key file: `release-key.asc` in this folder.
- Primary key fingerprint: `6CB8525003694A4A1AC8434DAAA487B347D88593`
  (RSA 4096, no expiry, user ID `Soqucoin Labs Release Signing`).

These two lines, the key file and its fingerprint, are the only source for the
release key. The keys in `contrib/gitian-keys/` are not release keys and sign no
Soqucoin release.

Signing a release
-----------------

The holder of the release key runs this on their own machine after the release
workflow has published the tag's archives and `SHA256SUMS`:

    contrib/release-signing/sign-sha256sums.py sign --tag v2.7.0 --fingerprint <primary key fingerprint>

The script downloads the release with `gh`, checks every archive against
`SHA256SUMS`, signs `SHA256SUMS` with the key of that fingerprint, checks the
signature against `release-key.asc` in a new, empty keyring, uploads
`SHA256SUMS.asc` and checks the published release again. It refuses, and uploads
nothing, when the tag, a hash, the list of archives or the key does not match.
It never replaces an asset.

Verifying a release
-------------------

A user who downloads one archive follows "Verify a release" in
[doc/release-process.md](/doc/release-process.md).

The script's `verify` mode checks a complete release: a folder that holds every
archive `SHA256SUMS` lists, `SHA256SUMS` and `SHA256SUMS.asc`, and nothing else.
The public key file stays outside that folder:

    contrib/release-signing/sign-sha256sums.py verify --dir <folder> --fingerprint <primary key fingerprint>

Tests
-----

    python3 contrib/release-signing/test_sign_sha256sums.py

The tests make throwaway keys inside a temporary folder and a fake `gh` that
serves a release from a folder. Nothing they make outlives the run.
