#!/bin/sh
# Take the core seal from a GitHub run of .github/workflows/proof.yml, and refuse it unless GitHub's
# attestation says that workflow, in this repository, made exactly these bytes.
#
#   store/core/boot/fetch-seal.sh RUN_ID OUT_DIR /abs/path/to/the/image's/python3
#
# The attested seal covers the core only. This adds the pin for the image's own interpreter and
# writes OUT_DIR/CORE.sha256 for the signed pre-boot image (kos-boot refuses a manifest with no pin). Needs the gh command line,
# signed in. Not tested from this repository's own CI (it would need a run on main to exist first).
set -eu
run=$1 out=$2 python=$3
case "$python" in /*) ;; *) echo "fetch-seal: the interpreter path must be absolute" >&2; exit 1 ;; esac
repo=${KOS_REPO:-zach909/kernal-os}
mkdir -p "$out"
gh run download "$run" --repo "$repo" --name kos-core-seal --dir "$out"
for f in CORE.sha256 CORE.proof.json; do
    gh attestation verify "$out/$f" --repo "$repo" \
        --signer-workflow "$repo/.github/workflows/proof.yml" >/dev/null \
        || { echo "fetch-seal: $f is not attested by $repo's proof workflow; refusing it" >&2; rm -rf "$out"; exit 1; }
done
want=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["manifest_sha256"])' "$out/CORE.proof.json")
have=$(sha256sum < "$out/CORE.sha256" | cut -c1-64)
[ "$want" = "$have" ] || { echo "fetch-seal: CORE.sha256 does not match its proof record; refusing it" >&2; rm -rf "$out"; exit 1; }
grep -q '  @interpreter$' "$out/CORE.sha256" && { echo "fetch-seal: the attested seal already pins an interpreter; refusing it" >&2; rm -rf "$out"; exit 1; }
printf '%s  @interpreter\n' "$(sha256sum < "$(realpath "$python")" | cut -c1-64)" >> "$out/CORE.sha256"
echo "fetch-seal: core seal from run $run verified ($want); interpreter pinned"
