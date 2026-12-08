# Releases

**When this applies:** changing `.github/workflows/release.yml` or `prerelease.yml`, what a release ships, the npm publish, or the Homebrew formula a release writes. Indexed from the root [`AGENTS.md`](../../AGENTS.md), which still applies.

## Releases — verifiable assets and npm provenance

Customers run Apex with access to their targets and credentials, so each release says what built it and lets anyone check a download. `release.yml` (pushes to `release`) and `prerelease.yml` (pushes to `canary`) do this for every release.

- **Every release ships `checksums.txt`**: one `<sha256 hex>  <asset name>` line (`sha256sum` format) for every other asset of the release. The install scripts on pensar.dev check the binary they download against it, and so does `pensar upgrade` on a binary install (`src/core/installation/binaryUpgrade.ts`, which also expects the asset names in `release.yml`), so its name and format do not change, and an asset added to a release gets a line in it.
- **Every asset and `checksums.txt` carry a build provenance attestation** from `actions/attest-build-provenance`. Only the job that attests gets `id-token: write` and `attestations: write`.
- **Verify a download** with `gh attestation verify <file> --repo pensarai/apex`, or download `checksums.txt` from the same release and run `sha256sum -c checksums.txt --ignore-missing` (`shasum -a 256 -c` on macOS).
- **npm publishes only from these two workflows, with `--provenance`**: `latest` from `release.yml`, `canary` from `prerelease.yml`. Never publish `@pensar/apex` from a laptop or another workflow; a version without provenance did not come from here.
- **The Homebrew formula is written only from verified assets.** The `homebrew` job in `release.yml` downloads the four macOS and Linux tarballs and `checksums.txt` from the release it follows, checks each tarball with `sha256sum --check` against its one line in `checksums.txt`, and runs `gh attestation verify --signer-workflow pensarai/apex/.github/workflows/release.yml --source-digest "$GITHUB_SHA" --source-ref "$GITHUB_REF"` on `checksums.txt` and each tarball, so an asset attested by a release run of another commit is rejected. Only then does it check out `pensarai/homebrew-tap` and write `Formula/apex.rb` with the sums from `checksums.txt`; any failure stops the job before the tap token is used. Keep the formula in the shape the tap's `scripts/check-formula.sh` accepts: `url "<release asset URL>"` with no options, its `sha256` on the next line, and no URL but `homepage "https://github.com/pensarai/apex"`.
- **The release workflows never run a remote script.** They check the assets they just built; the install scripts are documented in the release notes, not executed.
