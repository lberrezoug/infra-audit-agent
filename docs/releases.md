# Releases

1. Tag a commit of `main`: `git tag -a vX.Y.Z -m "..." && git push origin vX.Y.Z`.
2. GitHub Actions runs the tests, builds `infra-audit-agent-linux-amd64` and publishes it with `SHA256SUMS`.
3. The maintainer rebuilds the same version locally (`VERSION=X.Y.Z ./dev.sh build`), checks that the
   checksum is the same, then signs the version followed by `SHA256SUMS` with the release key (Ed25519,
   kept off GitHub), so that a signed file cannot be reused for another version:

   ```bash
   { printf 'infra-audit-agent vX.Y.Z\n'; cat SHA256SUMS; } > signed.txt
   openssl pkeyutl -sign -inkey release-key.pem -rawin -in signed.txt | base64 -w0 > SHA256SUMS.sig
   ```

   and commits it to `main` as `signatures/vX.Y.Z/SHA256SUMS.sig`.

Anyone can check a release with the public key `docs/release-key.pub.pem`, `SHA256SUMS` from the
release and `SHA256SUMS.sig` from `signatures/vX.Y.Z/`:

```bash
{ printf 'infra-audit-agent vX.Y.Z\n'; cat SHA256SUMS; } > signed.txt
base64 -d SHA256SUMS.sig > sig.bin
openssl pkeyutl -verify -pubin -inkey release-key.pub.pem -rawin -in signed.txt -sigfile sig.bin
sha256sum -c SHA256SUMS
```

The BERREZOUG Infrastructure Audit platform does the same check before it offers a version to the servers.
