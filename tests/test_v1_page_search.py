"""Scriptless search must be scoped, inert, and land on visible controls."""
import html
import re
from urllib.parse import urlsplit, parse_qs

import pytest

from mail_agent import pages
from mail_agent.actions import Action
from mail_agent.core import PermissionDenied
from test_v1_approvals import _approval_app, _human_headers
from test_v1_page_identity import assert_only_the_page_script, human_client  # noqa: F401
from starlette.testclient import TestClient


def links(document):
    return [html.unescape(href) for href in re.findall(r'class="search-result" href="([^"]+)"', document)]


def test_header_places_both_tools_after_tabs(human_client):
    for route in ('/settings', '/approvals', '/search'):
        page = human_client.get(route).text
        assert '</nav><span class="bar-tools"><span class="find">' in page
        assert 'popovertarget="find" aria-label="Search everything"' in page
        assert '<a class="find-link" href="/search"' in page
        assert 'id="find" popover' in page
        assert_only_the_page_script(page)


def test_search_finds_and_reveals_folded_action_without_changing_permissions(human_client):
    before = human_client.get('/settings').text
    assert '<details class="perms">' in before
    result = human_client.get('/search', params={'q': 'ALICE archive_message'})
    assert result.status_code == 200
    target, = links(result.text)
    assert target == '/settings?focus=perm-acc-alice-archive_message#perm-acc-alice-archive_message'
    destination = human_client.get(target).text
    assert '<details class="perms" open>' in destination
    assert 'id="perm-acc-alice-archive_message"' in destination
    # Every mutation remains the same POST form with the same active permission.
    controls = lambda page: re.findall(r'<span class="on [^"]+"', page)
    assert controls(before) == controls(destination)
    assert '<details class="perms">' in human_client.get('/settings').text


@pytest.mark.parametrize('query, fragment', [
    ('every mailbox', 'every-mailbox'),
    ('Connect Outlook', 'connect-microsoft'),
    ('alice@gmail.test', 'mailbox-acc-alice'),
    ('Read a conversation', 'perm-default-get_thread'),
])
def test_search_results_resolve_to_existing_targets(human_client, query, fragment):
    result = human_client.get('/search', params={'q': query})
    targets = links(result.text)
    assert any(urlsplit(target).fragment == fragment for target in targets)
    for target in targets:
        assert f'id="{urlsplit(target).fragment}"' in human_client.get(target).text


def test_search_excludes_other_users_and_form_tokens(human_client):
    for query in ('bob', 'acc-bob', 'refresh-alice', 'csrf'):
        result = human_client.get('/search', params={'q': query})
        assert not links(result.text)
        assert 'No results.' in result.text
    result = human_client.get('/search', params={'q': 'alice'})
    assert 'bob@gmail.test' not in result.text
    assert 'name="csrf"' not in result.text
    assert result.headers['cache-control'] == 'no-store'
    assert "default-src 'none'" in result.headers['content-security-policy']


def test_search_query_escaping_empty_long_and_theme(human_client):
    for query in ('"><script>alert(1)</script>', '   ', 'x' * 200):
        result = human_client.get('/search', params={'q': query})
        assert result.status_code == 200
        assert '<script>alert(1)' not in result.text
        assert_only_the_page_script(result.text)
        assert not links(result.text)
        value = html.unescape(re.search(r'id="search-input"[^>]+value="([^"]*)"', result.text)[1])
        assert value == query.strip()[:100]
    result = human_client.get('/search?q=archive&theme=dark')
    assert 'data-theme-choice="dark"' in result.text
    assert 'name="q" value="archive"' in result.text
    assert links(result.text)


def test_hostile_labels_are_text_and_target_ids_are_encoded():
    raw = '\"><img src=x onerror=alert(1)>'
    source = f'<article {pages.search_attrs(raw, raw, "needle")}>'
    result = pages.render_search('needle', [('/settings', source)])
    assert '<img' not in result
    target, = links(result)
    assert parse_qs(urlsplit(target).query)['focus'] == [raw]
    assert '&lt;img' in result


@pytest.mark.anyio
async def test_search_pending_actions_is_read_only_and_does_not_fetch_mail(tmp_path):
    app, requests, user_id, account_id = _approval_app(tmp_path)
    with pytest.raises(PermissionDenied):
        await app.state.core.invoke(user_id, Action.ARCHIVE_MESSAGE.value, {
            'account_id': account_id, 'message_id': 'message-1', 'nonce': 'search-read-only-01',
        })
    pending, = app.state.approvals.list_pending(user_id)
    before = len(requests)
    with TestClient(app) as client:
        result = client.get('/search?q=archive', headers=_human_headers(
            'user@example.test', 'human-token-user-1-0123456789abcdef'))
    assert result.status_code == 200
    assert any(urlsplit(target).fragment == f'approval-{pending.approval_id}' for target in links(result.text))
    assert len(requests) == before
    assert len(app.state.approvals.list_pending(user_id)) == 1
    assert 'name="csrf"' not in result.text
