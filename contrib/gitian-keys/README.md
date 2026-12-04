PGP keys
========

This folder contains the public keys of developers and active contributors.

These keys are inherited from Dogecoin Core's developers and builders; they are not Soqucoin release keys and sign no Soqucoin release, whose key is in [contrib/release-signing](/contrib/release-signing/README.md).

The keys are mainly used to sign git commits or the build results of gitian
builds.

You can import the keys into gpg as follows. Also, make sure to fetch the
latest version from the key server to see if any key was revoked in the
meantime.

```sh
gpg --import ./*.pgp
gpg --refresh-keys
```
