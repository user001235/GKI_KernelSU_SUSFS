#!/usr/bin/env bash
set -euo pipefail

mode=$1
output_dir=$2
repo=https://github.com/bmax121/KernelPatch
work_dir=$(mktemp -d)
trap 'rm -rf "$work_dir"' EXIT
mkdir -p "$output_dir"

download() {
  curl --fail --silent --show-error --location --retry 3 --max-time 180 "$1" --output "$2"
}

case "$mode" in
  stable)
    release="$work_dir/release.json"
    download https://api.github.com/repos/bmax121/KernelPatch/releases/latest "$release"
    tag=$(jq -er 'select(.draft == false and .prerelease == false) | .tag_name | select(test("^v?[0-9]+(\\.[0-9]+)+$"))' "$release")
    for asset in kptools-linux kpimg-android; do
      digest=$(jq -er --arg name "$asset" '.assets[] | select(.name == $name) | .digest | select(test("^sha256:[0-9a-f]{64}$"))' "$release")
      download "$repo/releases/download/$tag/$asset" "$output_dir/$asset"
      printf '%s  %s\n' "${digest#sha256:}" "$output_dir/$asset" | sha256sum --check
    done
    label="stable-$tag"
    ;;
  latest)
    git clone --depth 1 --single-branch --branch main "$repo.git" "$work_dir/source"
    commit=$(git -C "$work_dir/source" rev-parse HEAD)
    echo "KernelPatch main commit: $commit"

    # Match the arm64 compiler used by KernelPatch's own release workflow.
    toolchain=arm-gnu-toolchain-12.2.rel1-x86_64-aarch64-none-elf.tar.xz
    download "https://armkeil.blob.core.windows.net/developer/Files/downloads/gnu/12.2.rel1/binrel/$toolchain" "$work_dir/$toolchain"
    printf '%s  %s\n' 62d66e0ad7bd7f2a183d236ee301a5c73c737c886c7944aa4f39415aab528daf "$work_dir/$toolchain" | sha256sum --check
    mkdir "$work_dir/toolchain"
    tar -xf "$work_dir/$toolchain" --strip-components=1 -C "$work_dir/toolchain"

    make -s -C "$work_dir/source/kernel" -j"$(nproc)" ANDROID=1 \
      TARGET_COMPILE="$work_dir/toolchain/bin/aarch64-none-elf-" hdr kpimg
    make -s -C "$work_dir/source/tools" -j"$(nproc)"
    install -m 0755 "$work_dir/source/tools/kptools" "$output_dir/kptools-linux"
    install -m 0644 "$work_dir/source/kernel/kpimg" "$output_dir/kpimg-android"
    label="latest-${commit:0:12}"
    ;;
  *)
    echo "Unknown KernelPatch mode: $mode" >&2
    exit 1
    ;;
esac

chmod +x "$output_dir/kptools-linux"
version=$("$output_dir/kptools-linux" -v -k "$output_dir/kpimg-android")
echo "Prepared KernelPatch $label (payload version $version)"
echo "label=$label" >> "$GITHUB_OUTPUT"
