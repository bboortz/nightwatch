#!/usr/bin/env bash
# Build docs/handout.pdf from docs/handout.md (one-off tool for print; pandoc is NOT a runtime dependency).
#
# Needs: pandoc + a LaTeX engine (xelatex, e.g. texlive-xetex) and the DejaVu fonts.
# Optional: qrencode, for the QR code to the repository (without it the URL is printed instead).
#
# No pandoc at hand? Use an online converter that runs pandoc, for example https://pandoc.org/try/
# (from: markdown, to: latex), or a container:
#   docker run --rm -v "$PWD:/data" pandoc/extra docs/handout.md -o docs/handout.pdf --pdf-engine=xelatex
# Replace the QR_CODE_PLACEHOLDER line by hand in that case.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_URL="https://github.com/bboortz/nightwatch"
command -v pandoc >/dev/null || { echo "pandoc not found – see the header of $0 for alternatives" >&2; exit 1; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
if command -v qrencode >/dev/null; then
  qrencode -o "$tmp/qr.png" -s 6 -m 1 "$REPO_URL"
  qr="![]($tmp/qr.png){ width=3cm }"
else
  echo "qrencode not found – printing the URL instead of a QR code" >&2
  qr="**$REPO_URL**"
fi
sed "s|^QR_CODE_PLACEHOLDER\$|$qr|" docs/handout.md > "$tmp/handout.md"
pandoc "$tmp/handout.md" -o docs/handout.pdf --pdf-engine=xelatex
echo "wrote docs/handout.pdf"
