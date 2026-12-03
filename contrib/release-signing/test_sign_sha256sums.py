#!/usr/bin/env python3
"""Tests for sign-sha256sums.py against throwaway keys and a fake release.

Every key is made by this test inside its own temporary directory, without a
passphrase, and is gone when the test ends. A fake `gh` on PATH serves a release from
a directory and logs every upload, so a refusal can be checked to have uploaded
nothing. Needs gpg; run with: python3 contrib/release-signing/test_sign_sha256sums.py
"""
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "sign-sha256sums.py")
TAG = "v9.9.9"
REPO = "example/node"

FAKE_GH = r'''#!/usr/bin/env python3
import hashlib, json, os, shutil, sys
root = os.environ["FAKE_GH_ROOT"]
a = sys.argv[1:]
def opt(name):
    return a[a.index(name) + 1]
if a[:1] != ["release"] or opt("--repo") != "%s":
    sys.exit("fake gh: unexpected call %%r" %% a)
rel = os.path.join(root, "releases", a[2])
if not os.path.isdir(rel):
    sys.exit("release not found")
with open(os.path.join(root, "calls.log"), "a") as log:
    log.write(" ".join(a[:2]) + "\n")
def asset(n):
    # A new id whenever the content changes, as a replaced asset gets on GitHub.
    with open(os.path.join(rel, n), "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    if os.environ.get("FAKE_GH_BAD_DIGEST") == n:
        digest = "0" * 64
    return {"name": n, "id": "RA_" + hashlib.sha256(data).hexdigest()[:16], "size": len(data),
            "digest": "sha256:" + digest, "updatedAt": "2026-01-01T00:00:00Z"}
if a[1] == "view":
    print(json.dumps({"tagName": a[2], "assets": [asset(n) for n in sorted(os.listdir(rel))]}))
elif a[1] == "download":
    for n in os.listdir(rel):
        shutil.copy(os.path.join(rel, n), os.path.join(opt("--dir"), n))
    # Replace an asset under the same name once the first download has taken it.
    replace = os.environ.get("FAKE_GH_REPLACE")
    if replace:
        with open(os.path.join(rel, replace), "wb") as f:
            f.write(b"replaced under the same name")
elif a[1] == "upload":
    src = a[3]
    dst = os.path.join(rel, os.path.basename(src))
    if os.path.exists(dst):
        sys.exit("asset exists")
    shutil.copy(src, dst)
    if os.environ.get("FAKE_GH_MANGLE"):
        with open(dst, "r+b") as f:
            data = f.read()
            i = data.index(b"\n\n") + 4
            f.seek(i)
            f.write(bytes([data[i] ^ 1]))
else:
    sys.exit("fake gh: unexpected call %%r" %% a)
''' % REPO


def gpg(home, *args, check=True):
    return subprocess.run(["gpg", "--homedir", home, "--batch", "--no-tty"] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)


def make_key(home, uid):
    os.makedirs(home, mode=0o700, exist_ok=True)
    gpg(home, "--pinentry-mode", "loopback", "--passphrase", "",
        "--quick-gen-key", uid, "ed25519", "sign", "never")
    out = gpg(home, "--with-colons", "--list-keys", uid).stdout.decode()
    return [line.split(":")[9] for line in out.splitlines() if line.startswith("fpr:")][0]


def write_sums(directory):
    names = sorted(n for n in os.listdir(directory) if n.endswith((".tar.gz", ".zip")))
    with open(os.path.join(directory, "SHA256SUMS"), "w") as f:
        for n in names:
            with open(os.path.join(directory, n), "rb") as a:
                f.write("%s  %s\n" % (hashlib.sha256(a.read()).hexdigest(), n))


class SignTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="sqt")
        cls.keys_a = os.path.join(cls.tmp, "ka")
        cls.keys_b = os.path.join(cls.tmp, "kb")
        cls.fpr_a = make_key(cls.keys_a, "release test A <a@example.invalid>")
        cls.fpr_b = make_key(cls.keys_b, "release test B <b@example.invalid>")
        # The keyring of the signer holds both secret keys; the published file holds A.
        exported = gpg(cls.keys_b, "--armor", "--pinentry-mode", "loopback", "--passphrase", "",
                       "--export-secret-keys", cls.fpr_b).stdout
        with open(os.path.join(cls.tmp, "b.sec"), "wb") as f:
            f.write(exported)
        gpg(cls.keys_a, "--import", os.path.join(cls.tmp, "b.sec"))
        cls.pubkey_a = os.path.join(cls.tmp, "release-key.asc")
        with open(cls.pubkey_a, "wb") as f:
            f.write(gpg(cls.keys_a, "--armor", "--export", cls.fpr_a).stdout)
        cls.bin = os.path.join(cls.tmp, "bin")
        os.mkdir(cls.bin)
        fake = os.path.join(cls.bin, "gh")
        with open(fake, "w") as f:
            f.write(FAKE_GH)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)

    @classmethod
    def tearDownClass(cls):
        for home in (cls.keys_a, cls.keys_b):
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sqr", dir=self.tmp)
        self.release = os.path.join(self.root, "releases", TAG)
        os.makedirs(self.release)
        for name in ("soqucoin-%s-linux-x64.tar.gz" % TAG, "soqucoin-%s-windows-x64.zip" % TAG):
            with open(os.path.join(self.release, name), "wb") as f:
                f.write(os.urandom(4096))
        write_sums(self.release)

    def run_script(self, *args, home=None, fake=None):
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"],
                   GNUPGHOME=home or self.keys_a, FAKE_GH_ROOT=self.root)
        for key in ("FAKE_GH_MANGLE", "FAKE_GH_REPLACE", "FAKE_GH_BAD_DIGEST"):
            env.pop(key, None)
        env.update(fake or {})
        return subprocess.run([sys.executable, SCRIPT] + list(args), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def sign(self, fpr=None, home=None, tag=TAG, fake=None):
        return self.run_script("sign", "--tag", tag, "--fingerprint", fpr or self.fpr_a,
                               "--repo", REPO, "--pubkey", self.pubkey_a, home=home, fake=fake)

    def verify(self, directory):
        return self.run_script("verify", "--dir", directory, "--tag", TAG,
                               "--fingerprint", self.fpr_a, "--pubkey", self.pubkey_a)

    def uploads(self):
        path = os.path.join(self.root, "calls.log")
        if not os.path.exists(path):
            return 0
        with open(path) as f:
            return sum(1 for line in f if line.strip() == "release upload")

    def assert_refused(self, r, words):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(words, r.stderr.decode())
        self.assertEqual(self.uploads(), 0)
        self.assertNotIn("SHA256SUMS.asc", os.listdir(self.release))

    # The attack first: a signature over a changed SHA256SUMS must fail.
    def test_signature_over_changed_sums_fails(self):
        r = self.sign()
        self.assertEqual(r.returncode, 0, r.stderr)
        local = os.path.join(self.root, "user")
        shutil.copytree(self.release, local)
        self.assertEqual(self.verify(local).returncode, 0)
        # Replace an archive and write its new hash into SHA256SUMS, keeping the old signature.
        with open(os.path.join(local, "soqucoin-%s-linux-x64.tar.gz" % TAG), "wb") as f:
            f.write(b"replaced archive")
        write_sums(local)
        r = self.verify(local)
        self.assertEqual(r.returncode, 1)
        self.assertIn("signature does not verify", r.stderr.decode())
        # gpg alone agrees.
        home = os.path.join(self.root, "gv")
        os.mkdir(home, 0o700)
        g = gpg(home, "--import", self.pubkey_a, check=False)
        self.assertEqual(g.returncode, 0)
        g = gpg(home, "--verify", os.path.join(local, "SHA256SUMS.asc"),
                os.path.join(local, "SHA256SUMS"), check=False)
        self.assertNotEqual(g.returncode, 0)

    def test_good_set_is_signed_and_published(self):
        r = self.sign()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.uploads(), 1)
        self.assertIn("SHA256SUMS.asc", os.listdir(self.release))
        self.assertEqual(self.verify(self.release).returncode, 0)
        # A second run never replaces the signature.
        self.assertEqual(self.sign().returncode, 1)
        self.assertEqual(self.uploads(), 1)

    def test_published_signature_that_does_not_verify_is_reported(self):
        r = self.sign(fake={"FAKE_GH_MANGLE": "1"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("published release does not verify", r.stderr.decode())
        self.assertIn("gh release delete-asset %s SHA256SUMS.asc" % TAG, r.stderr.decode())

    def test_archive_replaced_under_same_name_during_run_is_refused(self):
        name = "soqucoin-%s-linux-x64.tar.gz" % TAG
        self.assert_refused(self.sign(fake={"FAKE_GH_REPLACE": name}), "assets changed during the run")

    def test_download_that_differs_from_server_digest_is_refused(self):
        name = "soqucoin-%s-windows-x64.zip" % TAG
        self.assert_refused(self.sign(fake={"FAKE_GH_BAD_DIGEST": name}), "server's digest")

    def test_changed_archive_is_refused(self):
        with open(os.path.join(self.release, "soqucoin-%s-windows-x64.zip" % TAG), "ab") as f:
            f.write(b"x")
        self.assert_refused(self.sign(), "hashes to")

    def test_changed_sums_is_refused(self):
        path = os.path.join(self.release, "SHA256SUMS")
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(("0" if text[0] != "0" else "1") + text[1:])
        self.assert_refused(self.sign(), "hashes to")

    def test_archive_missing_from_sums_is_refused(self):
        with open(os.path.join(self.release, "soqucoin-%s-macos-arm64.tar.gz" % TAG), "wb") as f:
            f.write(b"unlisted")
        self.assert_refused(self.sign(), "do not match SHA256SUMS")

    def test_wrong_key_is_refused(self):
        # B signs, but the published key file is A's.
        self.assert_refused(self.sign(fpr=self.fpr_b), "expected the one key")
        # The keyring holds no secret key for A.
        self.assert_refused(self.sign(home=self.keys_b), "could not sign")

    def test_other_tag_is_refused(self):
        self.assert_refused(self.sign(tag="v9.9.8"), "release not found")
        os.rename(os.path.join(self.root, "releases", TAG), os.path.join(self.root, "releases", "v9.9.8"))
        self.release = os.path.join(self.root, "releases", "v9.9.8")
        self.assert_refused(self.sign(tag="v9.9.8"), "does not carry the tag v9.9.8")

    def test_candidate_archive_in_final_release_is_refused(self):
        os.rename(os.path.join(self.release, "soqucoin-%s-windows-x64.zip" % TAG),
                  os.path.join(self.release, "soqucoin-%s-rc1-windows-x64.zip" % TAG))
        write_sums(self.release)
        self.assert_refused(self.sign(), "does not carry the tag %s" % TAG)


if __name__ == "__main__":
    unittest.main()
