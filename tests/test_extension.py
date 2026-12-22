import json
import zipfile
from pathlib import Path

import app

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "extension"


def test_app_origin_rules_still_hold():
    ext = "chrome-extension://abcdefghijklmnop"
    assert app.origin_allowed(ext, "/api/analyze")
    assert not app.origin_allowed(ext, "/api/mail/scan")
    assert not app.origin_allowed("https://evil.example", "/api/analyze")


def test_manifest_is_valid_and_files_exist():
    from tools.build_extension import referenced_files
    m = json.loads((EXT / "manifest.json").read_text())
    assert m["manifest_version"] == 3
    assert "<all_urls>" not in json.dumps(m)                      # no broad permissions
    assert m["host_permissions"] == ["https://rdap.org/*"]
    for f in referenced_files(m) + ["content/gmail-main.js", "ui/result.html", "ui/welcome.html", "ui/ui.js", "ui/ui.css"]:
        assert (EXT / f).exists(), f
    for f in ["text", "rules", "guidance", "website", "trust", "model", "analyzer"]:
        assert f"engine/{f}.js" in (EXT / "background.js").read_text()


def test_no_inline_scripts_in_extension_pages():
    for page in (EXT / "ui").glob("*.html"):
        html = page.read_text()
        assert "<script>" not in html, page.name                    # MV3 blocks inline scripts


def test_build_zip(tmp_path, monkeypatch):
    from tools import build_extension
    monkeypatch.setattr(build_extension, "ROOT", tmp_path)
    assert build_extension.main() == 0
    zips = list((tmp_path / "dist").glob("*.zip"))
    assert len(zips) == 1
    names = zipfile.ZipFile(zips[0]).namelist()
    assert "manifest.json" in names and "engine/analyzer.js" in names
