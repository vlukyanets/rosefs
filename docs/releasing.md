# Releasing

1. Set `version` in `Cargo.toml` (one for all crates), run `cargo check` to update `Cargo.lock`, commit, push.
2. `git tag vX.Y.Z && git push origin vX.Y.Z`. `.github/workflows/release.yml` refuses a tag that is not the version in
   `Cargo.toml`, runs CI on that commit, and publishes the archives of client and server with `SHA256SUMS`. Started by
   hand (Run workflow) it only builds the archives.
3. Update the AUR package, a repository of its own (`ssh://aur@aur.archlinux.org/rosefs.git`, by convention cloned to
   `../aur`): set `pkgver` in `PKGBUILD` and `pkgrel=1`, then

   ```sh
   updpkgsums && makepkg -f && makepkg --printsrcinfo > .SRCINFO
   git commit -am "rosefs X.Y.Z" && git push
   ```

## Why it is so

- The binaries are built on the oldest runner of GitHub: they need a glibc at least as new as that of the machine that
  linked them.
- CI sets `ROSEFS_REQUIRE_FUSE=1`, else a runner without FUSE would skip the end-to-end tests and still be green.
- The AUR package builds from the source archive of the tag. One `PKGBUILD` makes two packages, `rosefs` and
  `rosefs-server`: they come from the same build and have the same version. `!lto` is needed by `ring`: its C and
  assembler code cannot be linked with the LTO flags of makepkg.
