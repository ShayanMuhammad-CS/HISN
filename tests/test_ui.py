from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def _client() -> TestClient:
    app = create_app(settings=Settings(_env_file=None, environment="testing"))
    return TestClient(app)


def test_root_redirects_to_login() -> None:
    with _client() as client:
        resp = client.get("/", follow_redirects=False)
        assert resp.status_code == 302
        assert resp.headers["location"] == "/login"


def test_all_role_pages_render_clean_bootstrap_shells() -> None:
    pages = {
        "/login": ("Sign In to HISN", "login-form"),
        "/customer": ("Customer Dashboard", "create-tx-form"),
        "/officer": ("Bank Officer Dashboard", "officer-tx-body"),
        "/admin": ("Security Administrator Dashboard", "verify-audit-btn"),
    }
    with _client() as client:
        for path, (heading, element_id) in pages.items():
            resp = client.get(path)
            assert resp.status_code == 200
            assert heading in resp.text
            assert element_id in resp.text
            assert "hisn.css" in resp.text
            assert "type=\"file\"" not in resp.text  # Never upload private keys.


def test_static_assets_served_and_web_crypto_invariants_present() -> None:
    with _client() as client:
        for asset in (
            "/static/css/hisn.css",
            "/static/js/canonical.js",
            "/static/js/signing.js",
            "/static/js/api.js",
            "/static/js/app.js",
            "/static/img/hisn-logo-light.svg",
            "/static/img/hisn-logo-dark.svg",
            "/static/img/favicon.svg",
        ):
            resp = client.get(asset)
            assert resp.status_code == 200
            if asset.endswith(".svg"):
                assert "image/svg+xml" in resp.headers["content-type"]

    signing_js = (
        Path(__file__).resolve().parent.parent / "app" / "static" / "js" / "signing.js"
    ).read_text(encoding="utf-8")
    assert "RSA-PSS" in signing_js
    assert "SHA-256" in signing_js
    assert "saltLength: 32" in signing_js
    assert "indexedDB" in signing_js
    assert "false," in signing_js  # extractable: false
