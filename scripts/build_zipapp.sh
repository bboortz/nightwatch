#!/usr/bin/env bash
# Build dist/nightwatch.pyz: a single-file, stdlib-only bundle of the nightwatch package.
#
#   scripts/build_zipapp.sh                 # SOURCE_DATE_EPOCH defaults to the last commit time
#   SOURCE_DATE_EPOCH=1766016000 scripts/build_zipapp.sh
#
# Reproducible: entries are sorted, every timestamp is SOURCE_DATE_EPOCH, permissions are fixed,
# __pycache__ is excluded. Two builds of the same commit give the same sha256.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT="${1:-dist/nightwatch.pyz}"
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || echo 315532800)"
fi
export SOURCE_DATE_EPOCH
mkdir -p "$(dirname "$OUT")"

python3 -I - "$OUT" <<'PY'
import os, sys, time, zipfile
from pathlib import Path

out = Path(sys.argv[1])
epoch = max(int(os.environ["SOURCE_DATE_EPOCH"]), 315532800)  # zip cannot store dates before 1980
stamp = time.gmtime(epoch)[:6]
shebang = b"#!/usr/bin/env python3\n"
main = b"import sys\n\nfrom nightwatch.cli import main\n\nsys.exit(main())\n"

files = sorted(p for p in Path("nightwatch").rglob("*")
               if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc")

def add(zf, name, data):
    zi = zipfile.ZipInfo(name, date_time=stamp)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zi.create_system = 3  # unix, independent of the build host
    zf.writestr(zi, data)

tmp = out.with_suffix(".tmp")
with open(tmp, "wb") as fh:
    fh.write(shebang)
    with zipfile.ZipFile(fh, "w") as zf:
        add(zf, "__main__.py", main)
        for p in files:
            add(zf, p.as_posix(), p.read_bytes())
os.chmod(tmp, 0o755)
tmp.replace(out)
print(f"{out} ({len(files)} files, SOURCE_DATE_EPOCH={epoch})")
PY

if command -v sha256sum >/dev/null; then
  (cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")")
else
  (cd "$(dirname "$OUT")" && shasum -a 256 "$(basename "$OUT")")
fi
