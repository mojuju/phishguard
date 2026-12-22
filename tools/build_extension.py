"""
Package the browser extension for Chrome / Edge (and the Chrome Web Store).

    py -V:3.13 tools/build_extension.py          # -> dist/phishguard-extension-<version>.zip

Checks the manifest, makes sure every file it points to exists, and warns if the
AI model hasn't been exported yet.
"""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "extension"
SKIP = {".DS_Store", "Thumbs.db"}


def referenced_files(manifest: dict) -> list[str]:
    files = [manifest["background"]["service_worker"], manifest["action"]["default_popup"], *manifest["icons"].values()]
    for cs in manifest.get("content_scripts", []):
        files += cs.get("js", []) + cs.get("css", [])
    return files


def main() -> int:
    manifest = json.loads((EXT / "manifest.json").read_text(encoding="utf-8"))
    missing = [f for f in referenced_files(manifest) if not (EXT / f).exists()]
    if missing:
        print("Missing files:", ", ".join(missing))
        return 1
    model = EXT / "model" / "model.json"
    if model.exists():
        print(f"AI model included ({model.stat().st_size / 1e6:.1f} MB)")
    else:
        print("WARNING: no AI model (extension/model/model.json). Run tools/export_model.py first,\n"
              "         or the extension will use the rules only.")
    out = ROOT / "dist" / f"phishguard-extension-{manifest['version']}.zip"
    out.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(EXT.rglob("*")):
            if f.is_file() and f.name not in SKIP:
                z.write(f, f.relative_to(EXT))
    print(f"Built {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
