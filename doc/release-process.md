Release Process
====================

Before every release candidate:

* Update translations (ping wumpus on IRC) see [translation_process.md](https://github.com/soqucoin/soqucoin/blob/master/doc/translation_process.md#synchronising-translations).

* Update manpages, see [gen-manpages.sh](https://github.com/soqucoin/soqucoin/blob/master/contrib/devtools/README.md#gen-manpagessh).

Before every minor and major release:

* Update [bips.md](bips.md) to account for changes since the last release.
* Update version in sources (see below)
* Write release notes (see below)
* Update `src/chainparams.cpp` nMinimumChainWork with information from the getblockchaininfo rpc.
  - ⚠ The mainnet value MUST come from a live Soqucoin mainnet node. It ships as
    `0x00` at launch: an unreachable value (e.g. one inherited from an upstream
    codebase) latches every fresh node in IBD, and IsInitialBlockDownload()
    gates getblocktemplate and the auxpow work RPCs, so no node can serve
    mining work (Phase A pre-launch audit finding, 2026-08-29).
* Update `src/chainparams.cpp` defaultAssumeValid  with information from the getblockhash rpc.
  - The selected value must not be orphaned so it may be useful to set the value two blocks back from the tip.
  - Testnet should be set some tens of thousands back from the tip due to reorgs there.
  - This update should be reviewed with a reindex-chainstate with assumevalid=0 to catch any defect
     that causes rejection of blocks in the past history.

Before every major release:

* Update hardcoded [seeds](/contrib/seeds/README.md), see [this pull request](https://github.com/soqucoin/soqucoin/pull/7415) for an example.
* Update [`BLOCK_CHAIN_SIZE`](/src/qt/intro.cpp) to the current size plus some overhead.

### First time / New builders

If you're using the automated script (found in [contrib/gitian-build.sh](/contrib/gitian-build.sh)), then at this point you should run it with the "--setup" command. Otherwise ignore this.

Check out the source code in the following directory hierarchy.

    cd /path/to/your/toplevel/build
    git clone https://github.com/soqucoin-core/gitian.sigs.git
    git clone https://github.com/soqucoin-core/soqucoin-detached-sigs.git
    git clone https://github.com/devrandom/gitian-builder.git
    git clone https://github.com/soqucoin/soqucoin.git

### Soqucoin maintainers/release engineers, update version in sources

Update the following:

- `configure.ac`:
    - `_CLIENT_VERSION_MAJOR`
    - `_CLIENT_VERSION_MINOR`
    - `_CLIENT_VERSION_REVISION`
    - `_CURRENT_RELEASE_DATE`
    - `_EXPECTED_DAYS_TO_NEXT_RELEASE` if necessary
    - Don't forget to set `_CLIENT_VERSION_IS_RELEASE` to `true`
- `src/clientversion.h`: (this mirrors `configure.ac` - see issue #3539)
    - `CLIENT_VERSION_MAJOR`
    - `CLIENT_VERSION_MINOR`
    - `CLIENT_VERSION_REVISION`
    - Don't forget to set `CLIENT_VERSION_IS_RELEASE` to `true`
- `doc/README.md` and `doc/README_windows.txt`
- `doc/Doxyfile`: `PROJECT_NUMBER` contains the full version
- `contrib/gitian-descriptors/*.yml`: usually one'd want to do this on master after branching off the release - but be sure to at least do it before a new major release

Write release notes. git shortlog helps a lot, for example:

    git shortlog --no-merges v(current version, e.g. 0.7.2)..v(new version, e.g. 0.8.0)

(or ping @wumpus on IRC, he has specific tooling to generate the list of merged pulls
and sort them into categories based on labels)

Generate list of authors:

    git log --format='%aN' "$*" | sort -ui | sed -e 's/^/- /'

Tag version (or release candidate) in git

    git tag -s v(new version, e.g. 0.8.0)

### Publish and sign the release

Pushing the tag runs the release workflow (`.github/workflows/release.yml`). It
builds the archives and publishes them on the tag's GitHub release with
`SHA256SUMS`. It does not sign anything.

When the workflow has published the release, the holder of the release key signs
`SHA256SUMS` on their own machine, with `gh` logged in to an account that can edit
the release:

    contrib/release-signing/sign-sha256sums.py sign --tag v(new version) --fingerprint <release key fingerprint>

The fingerprint is the one in [contrib/release-signing/README.md](/contrib/release-signing/README.md).
The script refuses, and uploads nothing, when an archive does not match
`SHA256SUMS`, when the release holds a file `SHA256SUMS` does not list, when an
archive's name does not carry the tag, or when the signing key is not the key in
`contrib/release-signing/release-key.asc`. On success the release carries
`SHA256SUMS.asc`, a detached armored signature over `SHA256SUMS`. Then check the
release as a user would, with the commands below.

### Verify a release

The text below goes in the release notes as it stands, with the fingerprint filled in.

    Verify the download

    Download SHA256SUMS, SHA256SUMS.asc and the archive for your platform into one
    folder. Import the Soqucoin release key and check the signature:

        curl -sSLO https://raw.githubusercontent.com/soqucoin/soqucoin/main/contrib/release-signing/release-key.asc
        gpg --import release-key.asc
        gpg --verify SHA256SUMS.asc SHA256SUMS

    gpg must print "Good signature" and the primary key fingerprint
    <release key fingerprint>. A warning that the key is not certified with a
    trusted signature is expected; the fingerprint is what you check. Then check
    the archive against SHA256SUMS:

        sha256sum -c --ignore-missing SHA256SUMS            # Linux
        shasum -a 256 -c --ignore-missing SHA256SUMS        # macOS

    The archive's line must read OK.

### Setup and perform Gitian builds

If you're using the automated script (found in [contrib/gitian-build.sh](/contrib/gitian-build.sh)), then at this point you should run it with the "--build" command. Otherwise ignore this.

Setup Gitian descriptors:

    pushd ./soqucoin
    export SIGNER=(your Gitian key, ie bluematt, sipa, etc)
    export VERSION=(new version, e.g. 0.8.0)
    git fetch
    git checkout v${VERSION}
    popd

Ensure your gitian.sigs are up-to-date if you wish to gverify your builds against other Gitian signatures.

    pushd ./gitian.sigs
    git pull
    popd

Ensure gitian-builder is up-to-date:

    pushd ./gitian-builder
    git pull
    popd

### Fetch and create inputs: (first time, or when dependency versions change)

    pushd ./gitian-builder
    mkdir -p inputs
    wget -P inputs https://bitcoincore.org/cfields/osslsigncode-Backports-to-1.7.1.patch
    wget -P inputs https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/osslsigncode/1.7.1-1/osslsigncode_1.7.1.orig.tar.gz
    popd

Create the OS X SDK tarball, see the [OS X readme](README_osx.md) for details, and copy it into the inputs directory.

### Optional: Seed the Gitian sources cache and offline git repositories

By default, Gitian will fetch source files as needed. To cache them ahead of time:

    pushd ./gitian-builder
    make -C ../soqucoin/depends download SOURCES_PATH=`pwd`/cache/common
    popd

Only missing files will be fetched, so this is safe to re-run for each build.

NOTE: Offline builds must use the --url flag to ensure Gitian fetches only from local URLs. For example:

    pushd ./gitian-builder
    ./bin/gbuild --url soqucoin=/path/to/soqucoin,signature=/path/to/sigs {rest of arguments}
    popd

The gbuild invocations below <b>DO NOT DO THIS</b> by default.

### Build and sign Soqucoin Core for Linux, Windows, and OS X:

    pushd ./gitian-builder
    ./bin/gbuild --memory 3000 --commit soqucoin=v${VERSION} ../soqucoin/contrib/gitian-descriptors/gitian-linux.yml
    ./bin/gsign --signer $SIGNER --release ${VERSION}-linux --destination ../gitian.sigs/ ../soqucoin/contrib/gitian-descriptors/gitian-linux.yml
    mv build/out/soqucoin-*.tar.gz build/out/src/soqucoin-*.tar.gz ../

    ./bin/gbuild --memory 3000 --commit soqucoin=v${VERSION} ../soqucoin/contrib/gitian-descriptors/gitian-win.yml
    ./bin/gsign --signer $SIGNER --release ${VERSION}-win-unsigned --destination ../gitian.sigs/ ../soqucoin/contrib/gitian-descriptors/gitian-win.yml
    mv build/out/soqucoin-*-win-unsigned.tar.gz inputs/soqucoin-win-unsigned.tar.gz
    mv build/out/soqucoin-*.zip build/out/soqucoin-*.exe ../

    ./bin/gbuild --memory 3000 --commit soqucoin=v${VERSION} ../soqucoin/contrib/gitian-descriptors/gitian-osx.yml
    ./bin/gsign --signer $SIGNER --release ${VERSION}-osx-unsigned --destination ../gitian.sigs/ ../soqucoin/contrib/gitian-descriptors/gitian-osx.yml
    mv build/out/soqucoin-*-osx-unsigned.tar.gz inputs/soqucoin-osx-unsigned.tar.gz
    mv build/out/soqucoin-*.tar.gz build/out/soqucoin-*.dmg ../
    popd

Build output expected:

  1. source tarball (`soqucoin-${VERSION}.tar.gz`)
  2. linux 32-bit and 64-bit dist tarballs (`soqucoin-${VERSION}-linux[32|64].tar.gz`)
  3. windows 32-bit and 64-bit unsigned installers and dist zips (`soqucoin-${VERSION}-win[32|64]-setup-unsigned.exe`, `soqucoin-${VERSION}-win[32|64].zip`)
  4. OS X unsigned installer and dist tarball (`soqucoin-${VERSION}-osx-unsigned.dmg`, `soqucoin-${VERSION}-osx64.tar.gz`)
  5. Gitian signatures (in `gitian.sigs/${VERSION}-<linux|{win,osx}-unsigned>/(your Gitian key)/`)

### Verify other gitian builders signatures to your own. (Optional)

Add other gitian builders keys to your gpg keyring, and/or refresh keys.

    gpg --import soqucoin/contrib/gitian-keys/*.pgp
    gpg --refresh-keys

Verify the signatures

    pushd ./gitian-builder
    ./bin/gverify -v -d ../gitian.sigs/ -r ${VERSION}-linux ../soqucoin/contrib/gitian-descriptors/gitian-linux.yml
    ./bin/gverify -v -d ../gitian.sigs/ -r ${VERSION}-win-unsigned ../soqucoin/contrib/gitian-descriptors/gitian-win.yml
    ./bin/gverify -v -d ../gitian.sigs/ -r ${VERSION}-osx-unsigned ../soqucoin/contrib/gitian-descriptors/gitian-osx.yml
    popd

### Next steps:

Commit your signature to gitian.sigs:

    pushd gitian.sigs
    git add ${VERSION}-linux/${SIGNER}
    git add ${VERSION}-win-unsigned/${SIGNER}
    git add ${VERSION}-osx-unsigned/${SIGNER}
    git commit -a
    git push  # Assuming you can push to the gitian.sigs tree
    popd

Wait for Windows/OS X detached signatures:

- Once the Windows/OS X builds each have 3 matching signatures, they will be signed with their respective release keys.
- Detached signatures will then be committed to the [soqucoin-detached-sigs](https://github.com/doge/soqucoin-detached-sigs) repository, which can be combined with the unsigned apps to create signed binaries.

Create (and optionally verify) the signed OS X binary:

    pushd ./gitian-builder
    ./bin/gbuild -i --commit signature=v${VERSION} ../soqucoin/contrib/gitian-descriptors/gitian-osx-signer.yml
    ./bin/gsign --signer $SIGNER --release ${VERSION}-osx-signed --destination ../gitian.sigs/ ../soqucoin/contrib/gitian-descriptors/gitian-osx-signer.yml
    ./bin/gverify -v -d ../gitian.sigs/ -r ${VERSION}-osx-signed ../soqucoin/contrib/gitian-descriptors/gitian-osx-signer.yml
    mv build/out/soqucoin-osx-signed.dmg ../soqucoin-${VERSION}-osx.dmg
    popd

Create (and optionally verify) the signed Windows binaries:

    pushd ./gitian-builder
    ./bin/gbuild -i --commit signature=v${VERSION} ../soqucoin/contrib/gitian-descriptors/gitian-win-signer.yml
    ./bin/gsign --signer $SIGNER --release ${VERSION}-win-signed --destination ../gitian.sigs/ ../soqucoin/contrib/gitian-descriptors/gitian-win-signer.yml
    ./bin/gverify -v -d ../gitian.sigs/ -r ${VERSION}-win-signed ../soqucoin/contrib/gitian-descriptors/gitian-win-signer.yml
    mv build/out/soqucoin-*win64-setup.exe ../soqucoin-${VERSION}-win64-setup.exe
    mv build/out/soqucoin-*win32-setup.exe ../soqucoin-${VERSION}-win32-setup.exe
    popd

Commit your signature for the signed OS X/Windows binaries:

    pushd gitian.sigs
    git add ${VERSION}-osx-signed/${SIGNER}
    git add ${VERSION}-win-signed/${SIGNER}
    git commit -a
    git push  # Assuming you can push to the gitian.sigs tree
    popd

### After 3 or more people have gitian-built and their results match:

- Create `SHA256SUMS.asc` for the builds, and GPG-sign it:

```bash
sha256sum * > SHA256SUMS
```

The list of files should be:
```
soqucoin-${VERSION}-aarch64-linux-gnu.tar.gz
soqucoin-${VERSION}-arm-linux-gnueabihf.tar.gz
soqucoin-${VERSION}-i686-pc-linux-gnu.tar.gz
soqucoin-${VERSION}-x86_64-linux-gnu.tar.gz
soqucoin-${VERSION}-osx64.tar.gz
soqucoin-${VERSION}-osx.dmg
soqucoin-${VERSION}.tar.gz
soqucoin-${VERSION}-win32-setup.exe
soqucoin-${VERSION}-win32.zip
soqucoin-${VERSION}-win64-setup.exe
soqucoin-${VERSION}-win64.zip
```
The `*-debug*` files generated by the gitian build contain debug symbols
for troubleshooting by developers. It is assumed that anyone that is interested
in debugging can run gitian to generate the files for themselves. To avoid
end-user confusion about which file to pick, as well as save storage
space *do not upload these to the soqucoin.com server, nor put them in the torrent*.

- Sign it with the release key, a detached signature beside it (outputs `SHA256SUMS.asc`):
```
gpg --armor --detach-sign --digest-algo SHA512 --local-user <release key fingerprint> SHA256SUMS
```
  Do not clearsign it and do not delete `SHA256SUMS`; users verify the two files
  together. The script in [Publish and sign the release](#publish-and-sign-the-release)
  signs only a release the release workflow published.
Note: check that SHA256SUMS itself doesn't end up in SHA256SUMS, which is a spurious/nonsensical entry.

- Upload zips and installers, as well as `SHA256SUMS` and `SHA256SUMS.asc` from last step, to the soqucoin.com Github repo

- Create a [new GitHub release](https://github.com/soqucoin/soqucoin/releases/new) with a link to the archived release notes.

- Update soqucoin.com version - Langerhans to do

- Announce the release:

  - Release sticky on Soqucoin Forums: http://forum.soqucoin.com/forum/news-community/community-announcements

  - Soqucoin-development mailing list

  - Twitter, reddit /r/soqucoin

  - Update title of #soqucoin on Freenode IRC

  - Announce on reddit /r/soqucoin, /r/soqucoindev

- Add release notes for the new version to the directory `doc/release-notes` in git master

- To the moon!

