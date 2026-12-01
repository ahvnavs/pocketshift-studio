#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-v3.0.0}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"

echo "[release] Building PocketShift release artifacts for $VERSION..."

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

# 1. Build dist/community/ (Community Edition + MIT License)
COMMUNITY_DIR="$DIST_DIR/community"
mkdir -p "$COMMUNITY_DIR"

python3 - "$ROOT_DIR" "$COMMUNITY_DIR" <<'PY'
import os
import shutil
import sys

root_dir, target_dir = sys.argv[1], sys.argv[2]
exclude_top = {".git", ".pocketshift", "dist", "site"}
exclude_names = {"__pycache__", ".DS_Store"}

for item in os.listdir(root_dir):
    if item in exclude_top or item in exclude_names:
        continue
    src = os.path.join(root_dir, item)
    dst = os.path.join(target_dir, item)
    if os.path.isdir(src):
        shutil.copytree(
            src,
            dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store", "LICENSE-PRO-COMMERCIAL.txt"),
        )
    else:
        shutil.copy2(src, dst)
PY

cp "$ROOT_DIR/docs/LICENSE-COMMUNITY-MIT.txt" "$COMMUNITY_DIR/LICENSE"

python3 - "$COMMUNITY_DIR/pocketshift" "$COMMUNITY_DIR/.env.example" <<'PY'
import sys

cli_path, env_path = sys.argv[1], sys.argv[2]
with open(cli_path, "r", encoding="utf-8") as f:
    cli_txt = f.read()
cli_txt = cli_txt.replace('DEFAULT_EDITION="pro"', 'DEFAULT_EDITION="community"', 1)
with open(cli_path, "w", encoding="utf-8") as f:
    f.write(cli_txt)

with open(env_path, "r", encoding="utf-8") as f:
    env_txt = f.read()
env_txt = env_txt.replace("POCKETSHIFT_EDITION=pro", "POCKETSHIFT_EDITION=community", 1)
with open(env_path, "w", encoding="utf-8") as f:
    f.write(env_txt)
PY

chmod +x "$COMMUNITY_DIR/pocketshift" "$COMMUNITY_DIR/scripts/"*.sh

# 2. Build dist/pocketshift-pro-<version>.zip (Pro Edition + Commercial License)
PRO_STAGE="$DIST_DIR/.pro-staging/pocketshift-pro-$VERSION"
PRO_ZIP="$DIST_DIR/pocketshift-pro-$VERSION.zip"
mkdir -p "$PRO_STAGE"

python3 - "$ROOT_DIR" "$PRO_STAGE" <<'PY'
import os
import shutil
import sys

root_dir, target_dir = sys.argv[1], sys.argv[2]
exclude_top = {".git", ".pocketshift", "dist", "site"}
exclude_names = {"__pycache__", ".DS_Store"}

for item in os.listdir(root_dir):
    if item in exclude_top or item in exclude_names:
        continue
    src = os.path.join(root_dir, item)
    dst = os.path.join(target_dir, item)
    if os.path.isdir(src):
        shutil.copytree(
            src,
            dst,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store", "LICENSE-COMMUNITY-MIT.txt"),
        )
    else:
        shutil.copy2(src, dst)
PY

cp "$ROOT_DIR/docs/LICENSE-PRO-COMMERCIAL.txt" "$PRO_STAGE/LICENSE"
chmod +x "$PRO_STAGE/pocketshift" "$PRO_STAGE/scripts/"*.sh

if command -v zip >/dev/null 2>&1; then
  (cd "$DIST_DIR/.pro-staging" && zip -rq "$PRO_ZIP" "pocketshift-pro-$VERSION")
else
  python3 - "$DIST_DIR/.pro-staging" "$PRO_ZIP" <<'PY'
import os
import stat
import sys
import zipfile

stage_root, zip_path = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for current, _, files in os.walk(stage_root):
        for fname in sorted(files):
            full_path = os.path.join(current, fname)
            rel_path = os.path.relpath(full_path, stage_root)
            info = zipfile.ZipInfo(rel_path)
            st = os.stat(full_path)
            info.external_attr = (stat.S_IMODE(st.st_mode) & 0xFFFF) << 16
            with open(full_path, "rb") as f:
                zf.writestr(info, f.read())
PY
fi
rm -rf "$DIST_DIR/.pro-staging"

# 3. Build dist/site/
mkdir -p "$DIST_DIR/site"
cp -R "$ROOT_DIR/site/"* "$DIST_DIR/site/"

# 4. Copy branding logo to dist/branding/ and dist/site/
mkdir -p "$DIST_DIR/branding"
if [ -f "$ROOT_DIR/.pocketshift/branding/logo.svg" ]; then
  cp "$ROOT_DIR/.pocketshift/branding/logo.svg" "$DIST_DIR/branding/logo.svg"
  cp "$ROOT_DIR/.pocketshift/branding/logo.svg" "$DIST_DIR/site/logo.svg"
else
  python3 - "$ROOT_DIR/app" "$DIST_DIR/branding/logo.svg" "$DIST_DIR/site/logo.svg" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import main
for out in sys.argv[2:]:
    with open(out, "w", encoding="utf-8") as f:
        f.write(main.BRAND_LOGO_SVG + "\n")
PY
fi

# 5. Build dist/charts/pocketshift/
mkdir -p "$DIST_DIR/charts/pocketshift"
cp -R "$ROOT_DIR/charts/pocketshift/"* "$DIST_DIR/charts/pocketshift/"

echo "[release] Created artifacts:"
echo "  - $COMMUNITY_DIR"
echo "  - $PRO_ZIP"
echo "  - $DIST_DIR/site"
echo "  - $DIST_DIR/branding/logo.svg"
echo "  - $DIST_DIR/charts/pocketshift"
