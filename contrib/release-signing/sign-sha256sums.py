#!/usr/bin/env python3
"""Sign a node release's SHA256SUMS with the release key, or check a signed release.

sign: run by the holder of the release key on their own machine, after the release
workflow has published the tag's archives and SHA256SUMS. It downloads every asset of
the release with gh, checks that SHA256SUMS lists exactly the release's archives, each
with its tag in its name and its hash correct, makes the detached armored signature
SHA256SUMS.asc with the key named by --fingerprint, checks that signature against the
public key file kept in the repository, and uploads SHA256SUMS.asc with
`gh release upload`. It then downloads the release again and checks the published set.
It refuses, and uploads nothing, when the tag, a hash, the list of archives or the key
does not match. It never replaces an asset: a release that already carries
SHA256SUMS.asc is refused.

verify: checks a directory that holds a release's archives, SHA256SUMS and
SHA256SUMS.asc against the public key file, the same checks a user makes with
`gpg --verify` and `sha256sum -c`.

The signature is always checked in a new, empty keyring that holds only the public key
file, so a key that happens to sit in the signer's own keyring proves nothing. The
fingerprint must be 40 hexadecimal characters: a version 4 key, which every GnuPG
release in use reads. Python 3 standard library, gpg and gh only.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

DEFAULT_REPO = "soqucoin/soqucoin"
DEFAULT_PUBKEY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "release-key.asc")
SUMS = "SHA256SUMS"
SIG = "SHA256SUMS.asc"
SUMS_LINE = re.compile(r"^([0-9a-f]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._+-]*)$")
FINGERPRINT = re.compile(r"^[0-9A-F]{40}$")
TAG = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$")
ARCHIVE_SUFFIXES = (".tar.gz", ".zip")


class Refused(Exception):
    pass


def normalize_fingerprint(text):
    fpr = re.sub(r"\s", "", text).upper()
    if not FINGERPRINT.match(fpr):
        raise Refused("the fingerprint must be 40 hexadecimal characters (a version 4 key): %r" % text)
    return fpr


def parse_sums(data):
    """Return {archive name: hex digest} from SHA256SUMS bytes, or refuse."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Refused("%s is not ASCII" % SUMS)
    if not text.endswith("\n"):
        raise Refused("%s does not end with a newline" % SUMS)
    entries = {}
    for line in text[:-1].split("\n"):
        m = SUMS_LINE.match(line)
        if not m:
            raise Refused("%s has a line that is not '<sha256>  <archive>': %r" % (SUMS, line))
        digest, name = m.groups()
        if not name.endswith(ARCHIVE_SUFFIXES):
            raise Refused("%s lists %s, which is not a .tar.gz or .zip archive" % (SUMS, name))
        if name in entries:
            raise Refused("%s lists %s twice" % (SUMS, name))
        entries[name] = digest
    return entries


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def check_set(directory, tag, signed):
    """Check SHA256SUMS against the archives in directory; return the SHA256SUMS bytes."""
    with open(os.path.join(directory, SUMS), "rb") as f:
        data = f.read()
    entries = parse_sums(data)
    expected = set(entries) | {SUMS} | ({SIG} if signed else set())
    present = set(os.listdir(directory))
    if present != expected:
        extra = sorted(present - expected)
        missing = sorted(expected - present)
        raise Refused("the files do not match %s: not listed %s, missing %s" % (SUMS, extra, missing))
    for name, digest in sorted(entries.items()):
        # soqucoin-<tag>-<os>-<arch>, as the release workflow names them; for v2.7.0 this
        # refuses soqucoin-v2.7.0-rc1-linux-x64.tar.gz.
        if tag is not None and not re.match(r"soqucoin-%s-(linux|macos|windows)-[a-z0-9_]+\.(tar\.gz|zip)$"
                                            % re.escape(tag), name):
            raise Refused("%s does not carry the tag %s in its name" % (name, tag))
        actual = sha256_file(os.path.join(directory, name))
        if actual != digest:
            raise Refused("%s hashes to %s, %s says %s" % (name, actual, SUMS, digest))
    return data


def run(cmd, env=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)


def verify_signature(sums_path, sig_path, pubkey, fpr):
    """Check sig_path over sums_path in a keyring that holds only pubkey, signed by fpr."""
    if not os.path.isfile(pubkey):
        raise Refused("no public key file at %s" % pubkey)
    home = tempfile.mkdtemp(prefix="sqv")
    try:
        os.chmod(home, 0o700)
        gpg = ["gpg", "--homedir", home, "--batch", "--no-tty"]
        r = run(gpg + ["--import", pubkey])
        if r.returncode != 0:
            raise Refused("the public key file does not import: %s" % r.stderr.decode(errors="replace").strip())
        r = run(gpg + ["--with-colons", "--list-keys"])
        primaries = []
        after_pub = False
        for line in r.stdout.decode(errors="replace").splitlines():
            fields = line.split(":")
            if fields[0] == "fpr" and after_pub:
                primaries.append(fields[9])
            after_pub = fields[0] == "pub"
        if primaries != [fpr]:
            raise Refused("the public key file holds %s, expected the one key %s" % (primaries, fpr))
        r = run(gpg + ["--status-fd", "1", "--verify", sig_path, sums_path])
        status = [line.split()[1:] for line in r.stdout.decode(errors="replace").splitlines()
                  if line.startswith("[GNUPG:] ")]
        kinds = [s[0] for s in status if s]
        bad = [k for k in kinds if k in ("BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY")]
        valid = [s for s in status if s and s[0] == "VALIDSIG"]
        if r.returncode != 0 or bad or kinds.count("NEWSIG") != 1 or len(valid) != 1:
            raise Refused("the signature does not verify: %s" % (bad or r.stderr.decode(errors="replace").strip()))
        primary = valid[0][10] if len(valid[0]) > 10 else valid[0][1]
        if primary != fpr:
            raise Refused("the signature is by %s, expected %s" % (primary, fpr))
    finally:
        run(["gpgconf", "--homedir", home, "--kill", "all"])
        shutil.rmtree(home, ignore_errors=True)


def verify_release(directory, tag, pubkey, fpr):
    check_set(directory, tag, signed=True)
    verify_signature(os.path.join(directory, SUMS), os.path.join(directory, SIG), pubkey, fpr)


def gh(args):
    r = run(["gh"] + args)
    if r.returncode != 0:
        raise Refused("gh %s failed: %s" % (" ".join(args[:2]), r.stderr.decode(errors="replace").strip()))
    return r.stdout


def release_assets(tag, repo):
    info = json.loads(gh(["release", "view", tag, "--repo", repo, "--json", "tagName,assets"]))
    if info.get("tagName") != tag:
        raise Refused("the release found is %r, not %s" % (info.get("tagName"), tag))
    # Each asset with what identifies its content on the server: an asset replaced under
    # the same name gets a new id, and GitHub records each asset's sha256 digest.
    return sorted((a["name"], a.get("id"), a.get("digest"), a.get("size"), a.get("updatedAt"))
                  for a in info.get("assets", []))


def check_digests(directory, assets):
    """Each downloaded file must have the sha256 the server records for its asset."""
    for name, _id, digest, _size, _updated in assets:
        if digest and digest != "sha256:" + sha256_file(os.path.join(directory, name)):
            raise Refused("the download of %s does not match the server's digest %s" % (name, digest))


def download(tag, repo, directory):
    gh(["release", "download", tag, "--repo", repo, "--dir", directory])


def sign(args):
    tag = args.tag
    if not TAG.match(tag):
        raise Refused("the tag must look like v2.7.0 or v2.7.0-rc1: %r" % tag)
    fpr = normalize_fingerprint(args.fingerprint)
    assets = release_assets(tag, args.repo)
    names = [a[0] for a in assets]
    if SIG in names:
        raise Refused("release %s already carries %s; nothing was changed" % (tag, SIG))
    work = tempfile.mkdtemp(prefix="sqs")
    try:
        dl = os.path.join(work, "release")
        os.mkdir(dl)
        download(tag, args.repo, dl)
        if sorted(os.listdir(dl)) != names:
            raise Refused("the download does not match the release's assets %s" % names)
        check_digests(dl, assets)
        check_set(dl, tag, signed=False)
        sig = os.path.join(work, SIG)
        r = subprocess.run(["gpg", "--armor", "--detach-sign", "--digest-algo", "SHA512",
                            "--local-user", fpr, "--output", sig, os.path.join(dl, SUMS)])
        if r.returncode != 0 or not os.path.isfile(sig):
            raise Refused("gpg could not sign with %s" % fpr)
        verify_signature(os.path.join(dl, SUMS), sig, args.pubkey, fpr)
        # The release could have changed while the archives were checked, under the same
        # names too: compare each asset's id, digest, size and update time.
        if release_assets(tag, args.repo) != assets:
            raise Refused("the release's assets changed during the run; nothing was uploaded")
        gh(["release", "upload", tag, sig, "--repo", args.repo])
        back = os.path.join(work, "readback")
        os.mkdir(back)
        download(tag, args.repo, back)
        try:
            verify_release(back, tag, args.pubkey, fpr)
        except Refused as e:
            raise Refused("%s was uploaded but the published release does not verify (%s); "
                          "remove it with: gh release delete-asset %s %s --repo %s"
                          % (SIG, e, tag, SIG, args.repo))
        with open(sig, "rb") as a, open(os.path.join(back, SIG), "rb") as b:
            if a.read() != b.read():
                raise Refused("the published %s differs from the one made here" % SIG)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("signed and published %s for %s with %s" % (SIG, tag, fpr))


def verify(args):
    fpr = normalize_fingerprint(args.fingerprint)
    verify_release(args.dir, args.tag, args.pubkey, fpr)
    print("%s verifies with %s and every archive matches %s" % (SIG, fpr, SUMS))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sign", help="sign a published release's SHA256SUMS and upload the signature")
    s.add_argument("--tag", required=True)
    s.add_argument("--fingerprint", required=True, help="the release key's primary fingerprint")
    s.add_argument("--repo", default=DEFAULT_REPO)
    s.add_argument("--pubkey", default=DEFAULT_PUBKEY, help="the public key file in the repository")
    s.set_defaults(func=sign)
    v = sub.add_parser("verify", help="check a directory holding a signed release")
    v.add_argument("--dir", required=True)
    v.add_argument("--fingerprint", required=True)
    v.add_argument("--tag", help="also require the tag in every archive's name")
    v.add_argument("--pubkey", default=DEFAULT_PUBKEY)
    v.set_defaults(func=verify)
    args = p.parse_args(argv)
    try:
        args.func(args)
    except Refused as e:
        print("refused: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
