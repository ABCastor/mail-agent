"""Search opens from the keyboard on every page, and the one script that does it is same-origin only."""
import shutil
import subprocess
from pathlib import Path

import pytest

from mail_agent import pages
from test_v1_page_identity import assert_only_the_page_script, human_client  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]


def test_slash_and_command_k_open_the_search():
    """The key handling itself, run in node against a stand-in DOM (tests/js/shortcuts.test.mjs)."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed; the shortcut behaviour is unverified on this machine")
    result = subprocess.run([node, str(ROOT / "tests/js/shortcuts.test.mjs")], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr or result.stdout
    assert result.stdout.strip() == "ok 10"


@pytest.mark.parametrize("route", ["/settings", "/approvals", "/search", "/search?q=archive"])
def test_every_page_carries_the_shortcut_and_says_so(human_client, route):
    page = human_client.get(route).text
    assert_only_the_page_script(page)
    # The lens: a tooltip that names the key; the open search box: the Cmd K hint at its right edge.
    # Both stay hidden until the script that makes the keys work has run.
    assert '<span class="tip" aria-hidden="true">Search everything<kbd data-shortcut="slash" hidden>/</kbd></span>' in page
    assert '<kbd class="kbd-hint" data-shortcut="palette" aria-hidden="true" hidden>⌘K</kbd>' in page
    if route.startswith("/search"):
        assert 'id="search-input"' in page


def test_the_script_is_same_origin_versioned_and_cannot_be_inlined(human_client):
    page = human_client.get("/settings")
    csp = page.headers["content-security-policy"]
    assert "script-src 'self';" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "connect-src 'self';" in csp
    script = human_client.get(f"/static/casella.js?v={pages.JS_VERSION}")
    assert script.status_code == 200
    assert script.headers["content-type"].startswith("text/javascript")
    assert script.headers["x-content-type-options"] == "nosniff"
    assert "immutable" in script.headers["cache-control"]
    assert script.text == (ROOT / "mail_agent/static/casella.js").read_text()
    # nothing else under /static runs as script or escapes the folder
    for path in ("/static/../app.py", "/static/casella.py", "/static/fonts"):
        assert human_client.get(path).status_code == 404


def test_the_product_reads_casella_mail_agent(human_client):
    for route, title in (("/settings", "Settings"), ("/approvals", "Approvals"), ("/search", "Search")):
        page = human_client.get(route).text
        assert f"<title>{title} · Casella Mail Agent</title>" in page
        assert ('<a class="product-name" href="/settings"><span class="bn">Casella</span> '
                '<span class="bd">Mail Agent</span><span class="star" aria-hidden="true">*</span></a>') in page
