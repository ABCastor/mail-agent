"""Keep desktop notifications out of the test suite."""

from __future__ import annotations

import re

import pytest

from mail_agent.keep import keep_html as _real_keep_html


@pytest.fixture(autouse=True)
def _no_real_desktop_notifications(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAIL_AGENT_NOTIFY", "0")


def unmark(html: str) -> str:
    """A page without the marks that keep a translator off names, codes and ids (mail_agent/keep.py)."""
    return re.sub(r' translate="no"', "", re.sub(r'<span translate="no">(.*?)</span>', r"\1", html, flags=re.S))


@pytest.fixture(autouse=True)
def _pages_read_without_translator_marks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every page the human sees is marked for translators as it is made (mail_agent/pages.py shell). A test of a page's
    wording or markup should not move when a name gains a mark, so by default the tests read the page as its words stand,
    the marks taken off. tests/test_v1_translate.py asks for the real thing with the `marked_pages` fixture."""
    from mail_agent import pages

    monkeypatch.setattr(pages, "keep_html", lambda html: unmark(_real_keep_html(html)))


@pytest.fixture
def marked_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pages with their translator marks on, as the service sends them."""
    from mail_agent import pages

    monkeypatch.setattr(pages, "keep_html", _real_keep_html)
