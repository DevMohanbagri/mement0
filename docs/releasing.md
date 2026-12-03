# Releasing Mement0

This checklist covers cutting a new release across **GitHub Releases** (prebuilt static `x86_64` & `aarch64` Linux binaries), **crates.io**, and the **Arch Linux AUR** (`mement0` and `mement0-bin`).

---

## 1. Prepare Version Bump (if cutting a new version)

1. Update `[workspace.package].version` and the 7 internal `mement0-*` versions in [Cargo.toml](../Cargo.toml).
2. Update `pkgver` in:
   - [packaging/aur/PKGBUILD](../packaging/aur/PKGBUILD)
   - [packaging/aur/mement0-bin/PKGBUILD](../packaging/aur/mement0-bin/PKGBUILD)
   - [packaging/nix/flake.nix](../packaging/nix/flake.nix)
   - The `VERSION=` example in [README.md](../README.md)
3. Refresh `Cargo.lock` and verify everything passes:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
4. Commit and push to `main`.

---

## 2. Publish GitHub Release (Automatic via Tag)

Push a version tag matching `Cargo.toml` (for example `v0.1.0`):

```bash
git tag -a v0.1.0 -m "Mement0 v0.1.0"
git push origin v0.1.0
```

[`.github/workflows/release.yml`](../.github/workflows/release.yml) automatically:
- Verifies the tag matches `[workspace.package].version`.
- Builds fully static `musl` binaries on native `x86_64` (`ubuntu-latest`) and `aarch64` (`ubuntu-24.04-arm`) runners.
- Packages `mement0-v<ver>-<arch>-unknown-linux-musl.tar.gz` (binary + `shell/` hooks + `apparmor/mement0` + `README.md` + `LICENSE`) and `SHA256SUMS.txt`.
- Creates the GitHub Release with generated release notes.

---

## 3. Publish to crates.io

### Automatic (recommended)
Add a crates.io API token as the repository secret **`CARGO_REGISTRY_TOKEN`** in GitHub (`Settings → Secrets and variables → Actions`). When you push a `v*` tag, the `publish-crates` job in `release.yml` automatically runs `cargo publish --workspace --locked`.

### Manual
```bash
cargo login
cargo publish --workspace --locked
```

*(To dry-run packaging before publishing: `cargo package --workspace --no-verify`.)*

---

## 4. Publish / Update on Arch AUR (`mement0` & `mement0-bin`)

Requires an [AUR account](https://aur.archlinux.org/) with your SSH public key configured, plus `pacman-contrib` (`updpkgsums`).

### Source package (`mement0`)
```bash
git clone ssh://aur@aur.archlinux.org/mement0.git /tmp/aur-mement0
cp packaging/aur/PKGBUILD /tmp/aur-mement0/PKGBUILD
cd /tmp/aur-mement0
updpkgsums
makepkg --printsrcinfo > .SRCINFO
makepkg -si --noconfirm # test local install
git add PKGBUILD .SRCINFO
git commit -m "mement0 0.1.0-1"
git push
```

### Prebuilt static binary package (`mement0-bin`)
```bash
git clone ssh://aur@aur.archlinux.org/mement0-bin.git /tmp/aur-mement0-bin
cp packaging/aur/mement0-bin/PKGBUILD /tmp/aur-mement0-bin/PKGBUILD
cd /tmp/aur-mement0-bin
updpkgsums
makepkg --printsrcinfo > .SRCINFO
makepkg -si --noconfirm # test local install
git add PKGBUILD .SRCINFO
git commit -m "mement0-bin 0.1.0-1"
git push
```

*(Sync the final non-`SKIP` `sha256sums` back into `packaging/aur/` in this repo if you want them tracked in Git.)*
