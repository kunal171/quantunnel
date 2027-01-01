# Releasing the Rust workspace

The root SDK and nine implementation packages share a version. The app has
`publish = false` and ships in the GitHub release. The fuzz targets belong
to a separate, private workspace. The binary still ships in `quantunnel`.
The `quantunnel-cli` package provides its command implementation.

## Preparing a release

1. Update `workspace.package.version` and the exact internal dependency
   versions in the root manifest together. Move the changelog's unreleased
   notes under the matching numeric version heading. Refresh both lockfiles
   with `cargo check --workspace` and `cargo check --manifest-path fuzz/Cargo.toml`.
2. Run the commands below from the repository root on a clean release commit.
   Use the Rust version pinned in the release workflow. Cargo builds the
   packages against a temporary local registry during verification.
3. Review the package list and the feature migration notes before tagging.
   The release workflow checks the tag against the workspace version.

```sh
scripts/check-modules.sh
cargo test --workspace --locked
cargo publish --locked --workspace --exclude quantunnel-app --registry crates-io --dry-run
```

## Publishing

The [release workflow](../.github/workflows/release.yml) can publish the
workspace after the GitHub release succeeds. Configure a GitHub environment
named `crates-io` limited to release tags, with the environment secret
`CARGO_REGISTRY_TOKEN`. Grant publishing rights for the workspace packages,
including creation for their first release. Set the repository variable
`PUBLISH_CRATES` to `true` to opt in. With the variable unset, the GitHub
release runs alone.

The job verifies the entire set without credentials, then supplies the
token only to the publishing step. Cargo orders dependencies before
dependents. Uploads are individually permanent. If a job stops partway,
inspect the registry and verify the published versions against the tagged
sources before continuing. For recovery, use the same tagged commit,
exclude packages already uploaded with additional `--exclude NAME` options,
and repeat the dry run before removing `--dry-run`. If a published package
needs a correction, prepare a new version.
