#!/usr/bin/env bash
# Checks the EasyCrypt proofs; uses a local easycrypt or the official Docker image.
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1
HOST=$(pwd -W 2>/dev/null || pwd)
IMG="${EC_IMAGE:-ghcr.io/easycrypt/ec-test-box:r2026.10}"
if grep -nwE 'admit|admitted' *.ec; then exit 1; fi
for f in TriMix.ec Instance.ec; do
  if command -v easycrypt >/dev/null; then easycrypt compile -timeout 20 -I . "$f"
  else docker run --rm -v "$HOST:/w:ro" "$IMG" bash -lc "cp /w/*.ec /tmp/ && cd /tmp && opam exec -- easycrypt compile -timeout 20 -I . $f"; fi
  echo "ok   $f"
done
