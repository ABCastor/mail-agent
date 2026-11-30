"""A translator (Chrome's, Safari's, Google's page translator) must never change what is not prose.

On 2 October 2026 Google's translator turned "Castor" into "Castore", the signature line into a different sentence and
"Draft a forward" into "Disegna un attaccante" (a football forward). mail_agent/keep.py marks what must stay as written;
these tests read every page the way a translator does (what stands outside translate="no") and fail when a name, an
address, an identifier or the signature line is in it, when a page loses lang="en" or its kept head, or when a font is
served without the header Google's translated copy needs. Everything seeded here is invented.

The other tests read pages with the marks taken off (conftest.py); these ask for the real thing with `marked_pages`.
"""
from __future__ import annotations

import re
import time
from html.parser import HTMLParser
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from mail_agent import pages
from mail_agent.actions import Action
from mail_agent.core import approval_resource
from mail_agent.keep import keep_html, runs
from test_v1_settings import _human_basic_header, _make_settings_app

STATIC = Path(pages.__file__).parent / "static"
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
RAW = {"script", "style", "svg", "template", "textarea", "noscript"}


class _Translatable(HTMLParser):
    """The text a translator would rewrite: everything outside translate="no", scripts, styles, svg and the head. Written
    here on its own, not with keep.py: a check that used the marking's own code would pass whatever the marking missed."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.open: list[tuple[str, bool]] = []
        self.no = 0
        self.raw = 0
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in VOID:
            return
        kept = dict(attrs).get("translate") == "no"
        self.open.append((tag, kept))
        self.no += kept
        self.raw += tag in RAW

    def handle_endtag(self, tag):
        for i in range(len(self.open) - 1, -1, -1):
            if self.open[i][0] == tag:
                for t, k in self.open[i:]:
                    self.no -= k
                    self.raw -= t in RAW
                del self.open[i:]
                return

    def handle_data(self, data):
        if not self.no and not self.raw and data.strip():
            self.text.append(data)


def translatable(html: str) -> str:
    p = _Translatable()
    p.feed(re.sub(r"<!--.*?-->", "", html, flags=re.S))
    return "\n".join(p.text)


# What may not stand in translatable text, whatever page it is on (the rules, as a list).
NEVER = [
    ("the product's name", re.compile(r"Chip Logbook|Castor|Casella|Crossfeed")),
    ("the signature line", re.compile(r"we give a dam", re.I)),
    ("a code or capital abbreviation (UTC and AI are written right by a translator)", re.compile(r"\b(?!(?:UTC|AI)\b)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{2,}\b")),
    ("an identifier", re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")),
    ("an email address", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("a number with its unit", re.compile(r"\b\d[\d,.]*\s?(?:nm|NM|kg|km|pkm|mi|ft|kt|lb|hPa)\b")),
]


def leaks(html: str, also: tuple[str, ...] = ()) -> list[str]:
    text = translatable(html)
    found = []
    for what, pattern in NEVER:
        m = pattern.search(text)
        if m:
            found.append(f'{what}: "{m.group(0)}" in "{text[max(0, m.start() - 30) : m.end() + 40]!r}"')
    found += [f'seeded text "{s}"' for s in also if s in text]
    return found


# ---------------------------------------------------------------------------------------------
# The marking itself, case by case: each is a word the live pages were seen to lose.


def test_the_name_keeps_the_space_beside_it_inside_its_mark_and_only_the_name_is_marked():
    out = keep_html("<h2>Why Castor</h2><p>Made by Castor, a studio.</p>")
    assert 'Why<span translate="no"> Castor</span>' in out  # a translator trims what it rewrites: the space goes with the name
    assert 'Made by<span translate="no"> Castor</span>, a studio.' in out
    assert "<h2 translate" not in out  # never the whole heading: its other words still translate


def test_the_signature_line_the_names_and_the_models_are_kept_whole():
    assert keep_html('<span class="qt">we give a dam</span>') == '<span class="qt" translate="no">we give a dam</span>'
    out = keep_html("<p>Asked by Claude Code, answered by Gemini 3.1 Pro through Gmail.</p>")
    assert '<span translate="no"> Claude Code</span>' in out
    assert '<span translate="no"> Gemini 3.1 Pro </span>' in out
    assert '<span translate="no"> Gmail</span>' in out


def test_addresses_identifiers_codes_and_units_are_kept_and_the_prose_around_them_is_not():
    out = keep_html("<p>Allow archive_message in pilot@example.test for MCP, 816,881 nm, at https://x.example/a now.</p>")
    for kept in ("archive_message", "pilot@example.test", "MCP", "816,881 nm", "https://x.example/a"):
        assert re.search(rf'<span translate="no">[^<]*{re.escape(kept)}', out), kept
    assert "Allow" in translatable(out) and "now." in translatable(out)
    assert leaks(out) == []


def test_an_element_that_is_only_a_kept_word_is_marked_itself_with_no_new_element():
    assert keep_html('<b class="x">archive_message</b>') == '<b class="x" translate="no">archive_message</b>'
    assert keep_html('<a href="/">Home</a>') == '<a href="/" translate="no">Home</a>'
    assert keep_html("<code>free text</code>") == '<code translate="no">free text</code>'


def test_labels_of_data_stay_as_written_and_controls_and_sentences_translate():
    out = keep_html('<dl class="meta"><dt>Resource</dt><dd>Fwd: a subject</dd></dl><button>Save</button><p>Nothing is waiting.</p>')
    assert "<dt translate=\"no\">Resource</dt>" in out
    assert "<dd translate=\"no\">Fwd: a subject</dd>" in out  # a value in a details list: an address, a subject, an id
    assert "<button>Save</button>" in out
    assert "<p>Nothing is waiting.</p>" in out


def test_the_space_beside_a_kept_element_goes_into_a_mark_of_its_own_so_a_translator_cannot_trim_it_away():
    # Seen on the approvals page on 2 October 2026: "Archive in <code>x</code>" came back "Archivia inx".
    assert re.search(r'in<span translate="no"> </span><code translate="no">x</code>', keep_html("<p><b>Archive</b> in <code>x</code></p>"))
    assert '<code translate="no">a</code><span translate="no"> </span>and' in keep_html("<p><code>a</code> and more</p>")


def test_the_head_is_kept_scripts_and_svg_are_untouched_and_marking_twice_changes_nothing():
    page = '<!doctype html><html lang="en"><head><title>Settings · Casella Mail Agent</title></head><body><svg><text>LIEE</text></svg><script>var a="LIEE"</script><p>LIEE</p></body></html>'
    out = keep_html(page)
    assert '<head translate="no"><title>Settings · Casella Mail Agent</title></head>' in out
    assert "<svg><text>LIEE</text></svg><script>var a=\"LIEE\"</script>" in out
    assert keep_html(out) == out


def test_runs_join_neighbours_take_in_the_spaces_beside_a_word_and_leave_entities_alone():
    assert runs("LIDG-LIPK") == [[0, 9]]
    assert runs("from LIEE to") == [[4, 10]]
    assert runs("it&#39;s 5") == []


def test_marking_a_big_page_costs_milliseconds_not_the_budget_of_a_request():
    row = '<div class="perm"><span class="name">Read a message</span><span class="why">The full text of one message.</span><code>read_message</code><span class="k allow">Always allow</span></div>'
    page = f"<!doctype html><html lang=\"en\"><head><title>x</title></head><body>{row * 400}</body></html>"
    keep_html(page)
    t0 = time.perf_counter()
    for _ in range(10):
        keep_html(page)
    each = (time.perf_counter() - t0) / 10 * 1000
    print(f"keep_html on {len(page) // 1000} KB: {each:.1f} ms")
    assert each < 50, f"{each:.1f} ms"


# ---------------------------------------------------------------------------------------------
# Every page the service makes, seeded with invented mailboxes, an approval and a hostile subject.

SEEDED = ("pilot.mailbox@example.test", "ops.desk@example.test", "crew.office@example.test", "Fwd: Verified Flights for 10-Jan-26", "archive_message")


@pytest.fixture
def human(tmp_path, marked_pages):
    app, user_alice, _bob, acc_alice, _acc_bob = _make_settings_app(tmp_path)
    app.state.approvals.request(
        user_alice, acc_alice, Action.ARCHIVE_MESSAGE,
        approval_resource(Action.ARCHIVE_MESSAGE, "message-1", {"nonce": "nonce-0001-translate"}),
        "nonce-0001-translate",
        display_resource="Fwd: Verified Flights for 10-Jan-26 from crew.office@example.test",
        resolved_recipients=("crew.office@example.test",),
    )
    with TestClient(app) as client:
        client.headers["tailscale-user-login"] = "alice@example.test"
        client.headers["authorization"] = _human_basic_header("alice@example.test", "human-token-alice-0123456789abcdef")
        yield client


@pytest.mark.parametrize("route", ["/settings", "/approvals", "/search", "/search?q=archive"])
def test_every_page_keeps_names_addresses_identifiers_and_the_signature_to_itself(human, route):
    page = human.get(route).text
    assert leaks(page, SEEDED) == []
    assert '<html lang="en"' in page  # a translator is told the source language, so it does not have to guess
    assert '<head translate="no"' in page  # the tab keeps the name


def test_the_page_a_message_makes_is_marked_the_same(marked_pages):
    page = pages.message_page("Not found", "Nothing here for pilot.mailbox@example.test.", current="/approvals")
    assert leaks(page) == []
    assert 'lang="en"' in page and "<head translate=\"no\"" in page


def test_the_marks_are_really_on_in_a_page_the_service_sends(human):
    page = human.get("/settings").text
    assert 'translate="no"' in page and "Castor" in page
    assert re.search(r'<b class="wordmark" translate="no">Castor</b>', page)
    assert '<span translate="no">we give a dam</span>' in page


def test_no_ambiguous_one_word_action_is_left_to_a_translator():
    # "Draft a forward" came back "Disegna un attaccante" (a football forward), "Archive" the noun "Archivio".
    for action, (title, _why) in pages.ACTION_COPY.items():
        assert len(title.split()) >= 2, f"{action}: {title!r} is one word, with no sentence to read its sense from"


# ---------------------------------------------------------------------------------------------
# Fonts: Google shows a translated page from its own address, so a typeface served without this header is dropped there
# and the page falls back to a wider face (seen on the studio's site, round 58).


def test_every_font_is_served_with_access_control_allow_origin_star(human):
    fonts = sorted(p.name for p in (STATIC / "fonts").glob("*.woff2"))
    assert len(fonts) >= 3
    for name in fonts:
        r = human.get(f"/static/fonts/{name}")
        assert r.status_code == 200, name
        assert r.headers.get("access-control-allow-origin") == "*", name


def test_every_font_the_stylesheet_names_is_one_that_is_served_that_way(human):
    css = (STATIC / "mail-agent.css").read_text()
    named = re.findall(r"url\((/static/fonts/[^)]+\.woff2)\)", css)
    assert named
    for url in named:
        r = human.get(url)
        assert r.status_code == 200, url
        assert r.headers.get("access-control-allow-origin") == "*", url
