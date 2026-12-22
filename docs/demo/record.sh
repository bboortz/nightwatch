#!/usr/bin/env bash
# Record the 40C3 demo: asciinema casts + a browser screencast, combined into one ~90 s MP4.
#
# Needs (recording machine only, never runtime deps): asciinema, agg (asciinema GIF/MP4 renderer,
# https://github.com/asciinema/agg), ffmpeg with x11grab, a browser. Network access to the targets.
# Targets: only the consented hosts in docs/demo/demo.toml (benni.tech, scanme.nmap.org).
#
# Usage: docs/demo/record.sh [path/to/nightwatch.pyz]     (default: python3 -m nightwatch)
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=docs/demo
export NIGHTWATCH_CONFIG="$OUT/demo.toml"
NW="${1:+python3 $1}"; NW="${NW:-python3 -m nightwatch}"
for t in asciinema agg ffmpeg; do command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 1; }; done
mkdir -p out

echo "== 1/4 terminal casts"
asciinema rec "$OUT/refusal.cast" --cols 120 --rows 32 --overwrite \
  -c "$NW run example.org; echo \"exit code: \$?\""
asciinema rec "$OUT/benni.tech.cast" --cols 120 --rows 32 --overwrite -c "
  $NW --version
  $NW run benni.tech --dry-run | head -25
  $NW run benni.tech --sarif out/benni.tech.sarif --csv out/benni.tech.csv
  ls -l out/"
asciinema rec "$OUT/scanme.cast" --cols 120 --rows 32 --overwrite -c "$NW run scanme.nmap.org"

echo "== 2/4 render casts to video (idle time capped, sped up)"
for c in refusal benni.tech; do
  agg --idle-time-limit 1 --speed 2 --font-size 20 "$OUT/$c.cast" "/tmp/nw-$c.gif"
  ffmpeg -y -loglevel error -i "/tmp/nw-$c.gif" -movflags faststart -pix_fmt yuv420p \
    -vf "scale=1280:-2:flags=lanczos,fps=25" "/tmp/nw-$c.mp4"
done

echo "== 3/4 browser screencast (35 s): follow docs/demo-40c3.md section 3 while this records"
xdg-open out/benni.tech.de.html >/dev/null 2>&1 || true
sleep 3
ffmpeg -y -loglevel error -f x11grab -framerate 25 -video_size "${SCREEN:-1920x1080}" -i "${DISPLAY:-:0}" \
  -t 35 -vf "scale=1280:-2,fps=25" -pix_fmt yuv420p /tmp/nw-browser.mp4

echo "== 4/4 combine and cap at 90 s / < 20 MB"
printf "file '/tmp/nw-%s.mp4'\n" refusal benni.tech browser > /tmp/nw-list.txt
ffmpeg -y -loglevel error -f concat -safe 0 -i /tmp/nw-list.txt -t 90 \
  -c:v libx264 -crf 30 -preset slow -an -movflags faststart "$OUT/40c3-preview.mp4"
ls -l "$OUT/40c3-preview.mp4"
size=$(stat -c %s "$OUT/40c3-preview.mp4")
[ "$size" -lt 20000000 ] || { echo "MP4 is $size bytes (>= 20 MB): raise -crf and re-run step 4" >&2; exit 1; }
