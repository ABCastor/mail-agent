"""The product signature and theme choice must not weaken the human pages."""
from pathlib import Path
import re
import xml.etree.ElementTree as ET

import pytest
from starlette.testclient import TestClient

from mail_agent import pages
from mail_agent.brand import PRODUCT_MARK
from test_v1_settings import _human_basic_header, _make_settings_app


def assert_only_the_page_script(page: str) -> None:
    """The pages carry exactly one script: the same-origin file, deferred, with no inline code."""
    assert re.findall(r'<script\b[^>]*>.*?</script>', page, re.S) == [pages.SCRIPT_TAG]
    assert page.count('<script') == 1


@pytest.fixture
def human_client(tmp_path):
    app, *_ = _make_settings_app(tmp_path)
    with TestClient(app) as client:
        client.headers['tailscale-user-login'] = 'alice@example.test'
        client.headers['authorization'] = _human_basic_header(
            'alice@example.test', 'human-token-alice-0123456789abcdef',
        )
        yield client


@pytest.mark.parametrize('route', ['/settings', '/approvals', '/search'])
def test_theme_choice_survives_navigation_without_scripts(human_client, route):
    for theme, following in [('light', 'dark'), ('dark', 'system'), ('system', 'light')]:
        response = human_client.get(route, params={'theme': theme})
        assert response.status_code == 200
        assert f'data-theme-choice="{theme}"' in response.text
        assert f'name="theme" value="{following}"' in response.text
        assert 'HttpOnly' in response.headers['set-cookie']
        assert 'SameSite=strict' in response.headers['set-cookie']
        for page in ['/settings', '/approvals', '/search']:
            result = human_client.get(page)
            assert f'data-theme-choice="{theme}"' in result.text
            assert "default-src 'none'; style-src 'self'; font-src 'self'" in result.headers['content-security-policy']
            assert not re.search(r'\sstyle=|\son\w+=', result.text)
            assert_only_the_page_script(result.text)


def test_invalid_theme_is_inert_and_escaped(human_client):
    response = human_client.get('/settings', params={'theme': '"><script>alert(1)</script>'})
    assert response.status_code == 200
    assert 'data-theme-choice="system"' in response.text
    assert 'set-cookie' not in response.headers
    assert '<script>alert(1)' not in response.text
    assert_only_the_page_script(response.text)
    human_client.cookies.set('mail-agent-theme', '"><script>alert(1)</script>')
    assert 'data-theme-choice="system"' in human_client.get('/approvals').text


@pytest.mark.parametrize('route', ['/settings', '/approvals', '/search'])
def test_theme_choice_still_requires_human_auth(human_client, route):
    human_client.headers.pop('authorization')
    result = human_client.get(route, params={'theme': 'dark'})
    assert result.status_code == 401
    assert 'set-cookie' not in result.headers
    human_client.headers['authorization'] = 'Bearer mcp-token-alice-0123456789abcdef'
    result = human_client.get(route, params={'theme': 'dark'})
    assert result.status_code == 403
    assert 'set-cookie' not in result.headers


def test_product_name_has_one_runtime_source(monkeypatch):
    monkeypatch.setattr(pages, 'PRODUCT_NAME', 'New <name>')
    result = pages.render_approvals([])
    assert 'New &lt;name&gt;' in result
    assert 'Mail Agent' not in result
    assert 'New <name>' not in result
    assert '<span class="star" aria-hidden="true">*</span>' in result


def test_signature_targets_are_separate_and_logo_group_rotates_with_keyline():
    result = pages.render_approvals([])
    mark_link = re.search(r'<a class="product-mark".*?</a>', result).group()
    name_link = re.search(r'<a class="product-name".*?</a>', result).group()
    assert 'product-name' not in mark_link
    assert '<svg' not in name_link
    mark = ET.fromstring(PRODUCT_MARK)
    svg = next(e for e in mark.iter() if e.attrib.get('class') == 'castor')
    assert svg.attrib['viewBox'] == '0 0 24 24'
    assert svg.attrib['overflow'] == 'visible'
    groups = [e for e in svg.iter() if e.attrib.get('class') == 'hm-h']
    assert len(groups) == 1
    assert groups[0].tag.endswith('g')
    keyline, star = list(groups[0])
    assert keyline.attrib['d'] == star.attrib['d']
    assert keyline.attrib['fill'] == 'none'
    assert keyline.attrib['stroke'] == 'var(--paper)'
    assert keyline.attrib['stroke-width'] == '0.8'
    assert keyline.attrib['stroke-linejoin'] == 'round'
    assert star.attrib['fill'] == '#C4552A'
    assert list(svg)[0].attrib['fill'] == '#006770'
    assert not any(e.tag.endswith('mask') for e in svg.iter())



def test_readable_type_floor():
    css = (Path(pages.__file__).parent / 'static/mail-agent.css').read_text()
    sizes = re.findall(r'font-size:\s*([\d.]+)px', css)
    sizes += re.findall(r'font:\s*(?:\d+\s+)?([\d.]+)px/', css)
    assert sizes
    assert min(map(float, sizes)) >= 13
