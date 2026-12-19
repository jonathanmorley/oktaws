# shellcheck shell=bash
# Bump the release-binary hashes in nix/package.nix to the latest
# stable GitHub release: download the four platform tarballs, verify
# each against its .sha256 sidecar, hash them, and rewrite the hashes
# in place. The version itself comes from Cargo.toml (see flake.nix);
# this script only re-pins the hashes after a release is published.
set -euo pipefail

# Resolve nix/package.nix and Cargo.toml: next to this script when run
# from the checkout, else relative to the git top level (the built
# updateScript wrapper lives in the store).
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$here/package.nix" ]; then
  pkg="$here/package.nix"
  cargo="$here/../Cargo.toml"
elif [ -f "nix/package.nix" ]; then
  pkg="$PWD/nix/package.nix"
  cargo="$PWD/Cargo.toml"
else
  top="$(git rev-parse --show-toplevel)"
  pkg="$top/nix/package.nix"
  cargo="$top/Cargo.toml"
fi

current="$(awk '/^\[package\]/{seen=1} seen && /^version = /{gsub(/"/, "", $3); print $3; exit}' "$cargo")"
latest_tag="$(curl -fsSL -H 'Accept: application/vnd.github+json' https://api.github.com/repos/jonathanmorley/oktaws/releases/latest | jq -r .tag_name)"
latest="${latest_tag#v}"

if [ "$current" = "$latest" ]; then
  # Even at the latest version the hashes may be stale; always re-pin.
  echo "oktaws: Cargo.toml already at $latest ($latest_tag); refreshing hashes"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

declare -A new_hash old_hash
platforms=(aarch64-darwin x86_64-darwin aarch64-linux x86_64-linux)
declare -A assets=(
  ["aarch64-darwin"]=oktaws-aarch64-apple-darwin.tar.xz
  ["x86_64-darwin"]=oktaws-x86_64-apple-darwin.tar.xz
  ["aarch64-linux"]=oktaws-aarch64-unknown-linux-gnu.tar.xz
  ["x86_64-linux"]=oktaws-x86_64-unknown-linux-gnu.tar.xz
)
for platform in "${platforms[@]}"; do
  old_hash[$platform]="$(sed -n "s/^[[:space:]]*$platform = \"\(sha256-[^\"]*\)\".*/\1/p" "$pkg" | head -n1)"
  asset="${assets[$platform]}"
  curl -fsSL -o "$tmp/$asset" "https://github.com/jonathanmorley/oktaws/releases/download/$latest_tag/$asset"
  hex="$(nix hash file --base16 --type sha256 "$tmp/$asset")"
  sidecar="$(curl -fsSL "https://github.com/jonathanmorley/oktaws/releases/download/$latest_tag/$asset.sha256" | awk '{print $1}')"
  [ "$hex" = "$sidecar" ] || {
    echo "update.sh: $asset hash $hex != sidecar $sidecar" >&2
    exit 1
  }
  new_hash[$platform]="$(nix hash file --sri --type sha256 "$tmp/$asset")"
done

updated="$(mktemp)"
cp "$pkg" "$updated"
for platform in "${platforms[@]}"; do
  sed -i "s|${old_hash[$platform]}|${new_hash[$platform]}|g" "$updated"
done
mv "$updated" "$pkg"

echo "oktaws: $pkg hashes pinned to $latest_tag"
for platform in "${platforms[@]}"; do
  echo "  $platform ${old_hash[$platform]} -> ${new_hash[$platform]}"
done
