"""Tests for frontend i18n completeness and key parity across all supported languages."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def _load_i18n_metadata():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available on PATH")

    script = r"""
const fs = require("fs");
const vm = require("vm");
const code = fs.readFileSync(process.argv[1], "utf8");
const ctx = { window: {}, globalThis: {} };
vm.runInNewContext(code, ctx);
const bundle = ctx.window.NS8_I18N;
const out = {
  supported: bundle.SUPPORTED_LANGUAGES,
  keysByLang: {},
  typesByLang: {},
};
for (const [lang, dict] of Object.entries(bundle.TRANSLATIONS)) {
  out.keysByLang[lang] = Object.keys(dict).sort();
  out.typesByLang[lang] = Object.fromEntries(Object.entries(dict).map(([k, v]) => [k, typeof v]));
}
console.log(JSON.stringify(out));
"""
    proc = subprocess.run(
        [node, "-e", script, str(DOCS / "i18n.js")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return json.loads(proc.stdout)


def test_all_languages_have_identical_keys_and_value_types():
    meta = _load_i18n_metadata()
    supported_codes = [entry["code"] for entry in meta["supported"]]
    assert set(supported_codes) >= {"en", "de", "it", "fr", "es", "nl", "pt", "pl"}
    assert set(meta["keysByLang"].keys()) == set(supported_codes)

    en_keys = set(meta["keysByLang"]["en"])
    en_types = meta["typesByLang"]["en"]
    for code in supported_codes:
        lang_keys = set(meta["keysByLang"][code])
        assert lang_keys == en_keys, f"Language '{code}' key mismatch: missing={en_keys - lang_keys}, extra={lang_keys - en_keys}"
        assert meta["typesByLang"][code] == en_types, f"Language '{code}' value type mismatch vs 'en'"


def test_index_html_options_and_data_i18n_match_bundle():
    meta = _load_i18n_metadata()
    html = (DOCS / "index.html").read_text(encoding="utf-8")

    # Verify <select id="lang-select"> options match SUPPORTED_LANGUAGES
    select_match = re.search(r'<select[^>]*id="lang-select"[^>]*>(.*?)</select>', html, re.S)
    assert select_match, "lang-select not found in docs/index.html"
    option_codes = re.findall(r'<option\s+value="([^"]+)"', select_match.group(1))
    assert option_codes == [entry["code"] for entry in meta["supported"]]

    # Verify every data-i18n key exists in en translations
    en_keys = set(meta["keysByLang"]["en"])
    html_keys = set(re.findall(r'data-i18n="([^"]+)"', html))
    assert html_keys <= en_keys, f"Unknown data-i18n keys in index.html: {html_keys - en_keys}"


def test_every_t_call_in_app_js_exists_in_i18n():
    meta = _load_i18n_metadata()
    en_keys = set(meta["keysByLang"]["en"])
    app_js = (DOCS / "app.js").read_text(encoding="utf-8")
    referenced = set(re.findall(r'\bt\("([A-Za-z0-9_]+)"\)', app_js))
    assert referenced, "Expected t(...) calls in docs/app.js"
    missing = referenced - en_keys
    assert not missing, f"Undefined i18n keys referenced in app.js: {missing}"
