# Releasing

## One-time setup

1. Generate a minisign key pair offline:
   ```sh
   minisign -G -p minisign.pub -s minisign.key
   ```
2. Add the repository secrets `MINISIGN_SECRET_KEY` (the content of `minisign.key`) and `MINISIGN_PASSWORD`.
3. Publish the public key: put it in `install.sh` (`MINISIGN_PUBKEY`) and in the README verification section. Keep `minisign.key` offline as well.
4. Optional: create a Homebrew tap and a Scoop bucket from the templates in `packaging/`.

## Each release

1. Update `version` in `Cargo.toml` and `CHANGELOG.md`, then run `cargo build` to refresh `Cargo.lock`.
2. Make sure `cargo test --workspace`, `cargo clippy --all-targets -- -D warnings` and `cargo deny check` pass.
3. Create a signed tag and push it:
   ```sh
   git tag -s v0.1.0 -m "v0.1.0" && git push origin v0.1.0
   ```
4. The `Release` workflow then:
   - builds static binaries for five targets with a pinned toolchain, `SOURCE_DATE_EPOCH` and remapped paths;
   - writes `SHA256SUMS`, signs it with minisign (`SHA256SUMS.minisig`) and Sigstore (`SHA256SUMS.cosign.bundle`);
   - attaches SLSA build provenance (`gh attestation verify …`) and a CycloneDX SBOM;
   - opens a **draft** GitHub release;
   - rebuilds the Linux binary from scratch and compares hashes (reproducibility check).
5. Review the draft and publish it. Update the Homebrew and Scoop hashes from `SHA256SUMS`.

## macOS and Windows code signing (not yet automated)

Notarization needs an Apple Developer ID, and Authenticode needs a code-signing certificate. Until then, macOS users of the downloaded binary may need `xattr -d com.apple.quarantine sv`. Installing through Homebrew avoids this.
