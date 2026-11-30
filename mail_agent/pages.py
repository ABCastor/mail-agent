"""The human pages, rendered on the server. Every dynamic string arrives escaped by the caller.

One same-origin script adds the search shortcuts and in-place changes; without it every page
still works, each change a plain form post."""

from __future__ import annotations

import hashlib
import html
import time
from collections.abc import Iterable
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import quote

from mail_agent.actions import Action

from mail_agent.chip import CHIP_SVG
from mail_agent.keep import keep_html
from mail_agent.brand import PRODUCT_MARK, PRODUCT_NAME

_STAR = (
    "M218 407Q196 407 189.0 422.0Q182 437 186 456L208 569L127 499Q114 486 93.5 482.5Q73 479 61 501"
    "Q48 523 58.5 536.5Q69 550 85 555L194 595L95 631Q71 639 61.5 654.5Q52 670 64 692Q74 711 91.5 709.5"
    "Q109 708 122 697L209 620L190 724Q186 747 195.5 764.5Q205 782 230 782Q250 782 258.0 768.5Q266 755 261 734"
    "L238 619L320 689Q337 703 357.0 704.5Q377 706 389 684Q400 665 391.0 652.5Q382 640 362 633L252 594L352 556"
    "Q372 549 383.0 532.0Q394 515 382 493Q372 474 355.5 476.0Q339 478 325 491L238 568L257 465Q261 445 252.5 426.0"
    "Q244 407 218 407Z"
)
_T = 'transform="translate(0.629 42.121) scale(0.05067 -0.05067)"'
STAR = (
    '<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">'
    f'<g class="key" {_T} stroke-width="15.8" stroke-linejoin="round"><path d="{_STAR}"/></g>'
    f'<g class="star" {_T}><path d="{_STAR}"/></g></svg>'
)

# Plain words for each action, for people who have never seen the system.
ACTION_COPY: dict[str, tuple[str, str]] = {
    "list_accounts": ("See which mailboxes exist", "Names and addresses only."),
    "search_messages": ("Search mail", "Within a date window it must name; subjects and senders come back, not bodies."),
    "get_message": ("Read a message", "The full text of one message."),
    "get_thread": ("Read a conversation", "Every message in one thread."),
    "get_attachment": ("Download an attachment", "Saved to a folder on this Mac; never pasted into the agent's own context."),
    "list_labels": ("See the labels", "Names of the labels in this mailbox, nothing else."),
    "list_drafts": ("See which drafts exist", "Draft ids only; the text needs a separate read."),
    "get_draft": ("Read a draft", "The text of one saved draft."),
    "create_draft": ("Write a draft", "A new draft in Drafts. Nothing is sent."),
    "replace_draft": ("Rewrite a draft", "Replaces the text of an existing draft."),
    "reply_draft": ("Draft a reply", "A reply, saved as a draft on the conversation."),
    "forward_draft": ("Draft a forwarded message", "A forwarded copy of a message, saved as a draft."),
    "discard_draft": ("Discard a draft", "Moves a draft to the Bin, where it stays recoverable for 30 days. Reversible."),
    "archive_message": ("Archive a message", "Out of the inbox. Reversible."),
    "move_to_inbox_message": ("Move to inbox", "Back into the inbox. Reversible."),
    "trash_message": ("Move to Bin", "Reversible; the agent can never delete for good."),
    "restore_message": ("Restore from Bin", "Puts a binned message back into the inbox, or the archive if asked."),
    "set_flag": ("Star or unstar a message", "Marks a message as important, or not."),
    "set_read_state": ("Mark read or unread", ""),
    "undo_mutation": ("Undo one of its own changes", "Reverses an earlier action from its receipt."),
    "set_labels": ("Label a message", "Adds or removes your own labels on one message. Inbox, Bin, Spam, star and unread have their own switches."),
    "set_thread_labels": ("Label a conversation", "The same, for every message in one thread."),
    "archive_thread": ("Archive a conversation", "Every message in one thread leaves the inbox. Reversible."),
    "move_to_inbox_thread": ("Move a conversation to the inbox", "Every message in one thread goes back into the inbox. Reversible."),
    "set_spam": ("Mark as spam, or not", "Moves one message between Spam and the inbox. Reversible."),
    "trash_thread": ("Move a conversation to Bin", "Every message in one thread goes to Bin. Reversible for 30 days."),
    "restore_thread": ("Take a conversation out of Bin", "Puts a binned conversation back into the inbox, or the archive if asked."),
    "create_label": ("Create a label", "A new label of your own. Cannot be undone from here: deleting labels is deliberately not something the agent can do."),
    "rename_label": ("Rename a label", "Changes a label's name. Reversible."),
    "send_message": ("Send a new message", "Never on its own: one recipient, your approval, and off entirely on this instance."),
    "send_draft": ("Send a draft", "Never on its own: your approval every time, and off entirely on this instance."),
}
GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Read", ("list_accounts", "search_messages", "get_message", "get_thread", "get_attachment", "list_drafts", "get_draft", "list_labels")),
    ("Change", ("create_draft", "replace_draft", "reply_draft", "forward_draft", "discard_draft", "archive_message",
                "move_to_inbox_message", "trash_message", "restore_message", "set_flag", "set_read_state",
                "set_labels", "set_thread_labels", "archive_thread", "move_to_inbox_thread", "set_spam",
                "trash_thread", "restore_thread", "create_label", "rename_label", "undo_mutation")),
    ("Send", ("send_message", "send_draft")),
)
# The control shows the state in one or two words; the legend above carries the full phrasing.
MODE_WORDS = {
    "allow": "Always allow",
    "ask": "Ask me",
    "deny": "Blocked",
}
# The states use the signature's own shapes: the machine's circle for autonomous action, the
# human's asterisk for the action that waits for a person, and a struck circle for blocked.
_ICON_T = 'transform="translate(0.629 42.121) scale(0.05067 -0.05067)"'
# Each shape is drawn once per page and every control points at it: inlined at each of the
# 190 pickers on a five-mailbox settings page, the asterisk alone made the page 480KB.
ICON_SPRITE = (
    '<svg class="sprite" aria-hidden="true" focusable="false">'
    '<symbol id="ic-allow" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.4" fill="currentColor"/></symbol>'
    f'<symbol id="ic-ask" viewBox="0 0 24 24"><g {_ICON_T} fill="currentColor"><path d="{_STAR}"/></g></symbol>'
    '<symbol id="ic-deny" viewBox="0 0 24 24"><circle cx="12" cy="12" r="7.6" fill="none" stroke="currentColor" stroke-width="1.8"/>'
    '<path d="M6.6 17.4 17.4 6.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></symbol></svg>'
)
MODE_ICONS = {
    mode: f'<svg class="ic" width="14" height="14" aria-hidden="true"><use href="#ic-{mode}"/></svg>'
    for mode in ("allow", "ask", "deny")
}


def _static_version(name: str) -> str:
    """Content hash of a static file, so a cached copy never outlives a change."""
    try:
        return hashlib.sha256((Path(__file__).parent / "static" / name).read_bytes()).hexdigest()[:10]
    except OSError:
        return "0"


def _css_version() -> str:
    return _static_version("mail-agent.css")


CSS_VERSION = _css_version()
# The one script: the search shortcuts and in-place changes. Same origin only (script-src 'self'),
# never inline, and every page still works without it: each change is still a plain form post.
JS_VERSION = _static_version("casella.js")
SCRIPT_TAG = f'<script src="/static/casella.js?v={JS_VERSION}" defer></script>'


def plain_action(value: str) -> str:
    return ACTION_COPY.get(value, (value, ""))[0]


UNDERLINE = (
    '<svg class="ul" viewBox="0 0 120 8" preserveAspectRatio="none" aria-hidden="true">'
    '<path d="M2 5.4C22 2.9 44 6.2 63 4.1C82 2.1 100 5.6 118 3.2" fill="none" stroke="currentColor" '
    'stroke-width="1.6" stroke-linecap="round"/></svg>'
)
MAKER = Path(__file__).with_name("maker.html").read_text(encoding="utf-8")
FOOTER = (
    '<footer class="sig">'
    f'<span class="water">{CHIP_SVG}</span>'
    '<span class="words"><span class="by">'
    f'<a class="lock" href="https://abcastor.com/" aria-label="Castor, the studio"><b class="wordmark">Castor</b><i class="ast" aria-hidden="true">*</i></a></span></span>'
    f'<span class="quip"><span class="qt">we give a dam{UNDERLINE}</span><i class="ast" aria-hidden="true">{STAR}</i></span>'
    "</footer>"
)


LENS = '<svg xmlns="http://www.w3.org/2000/svg" class="castor-tool-icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><g fill="none" stroke="currentColor" stroke-linecap="round"><circle cx="10" cy="10" r="7" stroke-width="1.6"/><path d="M15.2 15.2 21 21" stroke-width="1.6"/></g></svg>'
THEME_ICON = '<svg xmlns="http://www.w3.org/2000/svg" class="castor-tool-icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><g class="t-sun"><circle cx="12" cy="12" r="5.25"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.28 5.28l1.41 1.41M17.31 17.31l1.41 1.41M18.72 5.28l-1.41 1.41M6.69 17.31l-1.41 1.41"/></g><g class="t-moon"><path d="M20.6 14.65A9 9 0 0 1 9.35 3.4 9 9 0 1 0 20.6 14.65Z"/><path class="t-asterisk" transform="translate(15.4 1.4) scale(.3)" d="M11.6743 21.5000Q10.5596 21.5000 10.2049 20.7400Q9.8503 19.9800 10.0529 19.0173L11.1676 13.2920L7.0636 16.8387Q6.4049 17.4973 5.3663 17.6747Q4.3276 17.8520 3.7196 16.7373Q3.0609 15.6227 3.5929 14.9387Q4.1249 14.2547 4.9356 14.0013L10.4583 11.9747L5.4423 10.1507Q4.2263 9.7453 3.7449 8.9600Q3.2636 8.1747 3.8716 7.0600Q4.3783 6.0973 5.2649 6.1733Q6.1516 6.2493 6.8103 6.8067L11.2183 10.7080L10.2556 5.4387Q10.0529 4.2733 10.5343 3.3867Q11.0156 2.5000 12.2823 2.5000Q13.2956 2.5000 13.7009 3.1840Q14.1063 3.8680 13.8529 4.9320L12.6876 10.7587L16.8423 7.2120Q17.7036 6.5027 18.7169 6.4267Q19.7303 6.3507 20.3383 7.4653Q20.8956 8.4280 20.4396 9.0613Q19.9836 9.6947 18.9703 10.0493L13.3969 12.0253L18.4636 13.9507Q19.4769 14.3053 20.0343 15.1667Q20.5916 16.0280 19.9836 17.1427Q19.4769 18.1053 18.6409 18.0040Q17.8049 17.9027 17.0956 17.2440L12.6876 13.3427L13.6503 18.5613Q13.8529 19.5747 13.4223 20.5373Q12.9916 21.5000 11.6743 21.5000Z" fill="currentColor" stroke="none" /></g><g class="t-system"><circle cx="12" cy="12" r="9"/><path class="t-half" d="M12 3a9 9 0 0 0 0 18Z" fill="currentColor" stroke="none"/></g></svg>'


def search_form(query: str = "", *, field_id: str = "global-search-input") -> str:
    # The key hint shows only once the script that makes the key work has run (it also writes
    # Ctrl K for a keyboard without a Command key).
    return (
        '<form class="search-form" method="get" action="/search" role="search">'
        f'<label class="sr" for="{field_id}">Search everything</label>'
        f'<span class="field"><input id="{field_id}" type="search" name="q" maxlength="100" '
        f'value="{html.escape(query, quote=True)}" placeholder="Search everything" autocomplete="off" required>'
        '<kbd class="kbd-hint" data-shortcut="palette" aria-hidden="true" hidden>\u2318K</kbd></span>'
        '<button class="btn" type="submit">Search</button></form>'
    )


def search_attrs(target: str, label: str, text: str = "") -> str:
    return (f'id="{html.escape(target, quote=True)}" '
            f'data-search-label="{html.escape(label, quote=True)}" '
            f'data-search="{html.escape(text, quote=True)}"')


class _SearchIndex(HTMLParser):
    """Index only explicitly marked UI content, never forms, tokens or raw HTML."""

    def __init__(self, route: str):
        super().__init__()
        self.route = route
        self.context = ""
        self.entries: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "article":
            self.context = attrs.get("data-search-label", "")
        if "data-search-label" in attrs:
            target = quote(attrs["id"], safe="")
            label = attrs["data-search-label"]
            if tag != "article" and self.context:
                label += " · " + self.context
            self.entries.append((label, attrs.get("data-search", ""),
                                 f"{self.route}?focus={target}#{target}"))

    def handle_endtag(self, tag):
        if tag == "article":
            self.context = ""


def render_search(query: str, documents: list[tuple[str, str]], *, theme: str = "system") -> str:
    query = query.strip()[:100]
    results = []
    if query:
        words = query.casefold().split()
        for route, document in documents:
            index = _SearchIndex(route)
            index.feed(document)
            for label, text, href in index.entries:
                if all(word in (label + " " + text).casefold() for word in words):
                    results.append(f'<li><a class="search-result" href="{html.escape(href, quote=True)}">'
                                   f'{html.escape(label)}</a></li>')
    body = '<h1>Search everything</h1>' + search_form(query, field_id="search-input")
    if query:
        body += (f'<p class="note">{len(results)} results</p><ul class="search-results">'
                 + "".join(results) + '</ul>') if results else '<p class="empty">No results. Try another name or a shorter search.</p>'
    else:
        body += '<p class="note">Find settings, actions and mailboxes on these pages.</p>'
    return shell("Search", body, current="/search", theme=theme, query=query)


def shell(title: str, body: str, *, current: str, theme: str = "system", query: str = "", front: bool = False) -> str:
    """front: the product's front page (Settings), where the name starts large and shrinks into the header."""
    theme = theme if theme in {"light", "dark", "system"} else "system"
    next_theme = {"system": "light", "light": "dark", "dark": "system"}[theme]
    theme_label = "Follow system theme" if next_theme == "system" else f"Switch to {next_theme}"
    name = html.escape(PRODUCT_NAME)
    # The name and what it is, each in its own box, so the header can set them in two voices.
    own, _, what = PRODUCT_NAME.partition(" ")
    words = f'<span class="bn">{html.escape(own)}</span> <span class="bd">{html.escape(what)}</span>' if what else name
    def nav(href: str, label: str) -> str:
        # The word with its bold copy beside it (data-t), so the tab keeps its width when it turns bold (mail-agent.css v3.0).
        cur = ' aria-current="page"' if href == current else ""
        return f'<a href="{href}"{cur}><span class="tl" data-t="{label}">{label}</span></a>'

    mast = (
        f'<header class="mast{" front" if front else ""}"><i class="here" aria-hidden="true"></i><div class="brand">'
        f'<a class="product-mark" href="/settings" aria-label="{name} settings">{PRODUCT_MARK}</a>'
        f'<a class="product-name" href="/settings">{words}<span class="star" aria-hidden="true">*</span></a></div>'
        f'<nav class="nav" aria-label="Main navigation">{nav("/settings", "Settings")}{nav("/approvals", "Approvals")}'
        '</nav><span class="bar-tools"><span class="find">'
        f'<button class="find-lens" type="button" popovertarget="find" aria-label="Search everything">{LENS}'
        '<span class="tip" aria-hidden="true">Search everything<kbd data-shortcut="slash" hidden>/</kbd></span></button>'
        f'<a class="find-link" href="/search" aria-label="Search everything">{LENS}</a></span>'
        f'<form class="theme-form" method="get" action="{current}">'
        f'<input type="hidden" name="q" value="{html.escape(query, quote=True)}">'
        f'<button class="theme-toggle" type="submit" name="theme" value="{next_theme}" '
        f'aria-label="{theme_label}" title="Theme: {theme}. {theme_label}">'
        f'{THEME_ICON}</button></form></span></header>'
        f'<div class="find-panel" id="find" popover>{search_form()}</div>'
    )
    return keep_html(
        f'<!doctype html><html lang="en" data-theme-choice="{theme}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)} · {name}</title>"
        f'<link rel="stylesheet" href="/static/mail-agent.css?v={CSS_VERSION}">{SCRIPT_TAG}</head>'
        f'<body>{ICON_SPRITE}<div class="wrap">{mast}<main>{body}</main>{FOOTER}{MAKER}</div></body></html>'
    )


def segmented(
    active: str,
    modes: Iterable[str],
    hidden_fields: str,
    endpoint: str = "/settings/permissions",
) -> str:
    parts: list[str] = []
    for mode in modes:
        word = MODE_WORDS[mode]
        icon = MODE_ICONS[mode]
        if mode == active:
            parts.append(f'<span class="on {mode}" aria-current="true" title="{word}">{icon}<i>{word}</i></span>')
        else:
            parts.append(
                f'<form method="post" action="{endpoint}">'
                f'{hidden_fields}<input type="hidden" name="mode" value="{mode}">'
                f'<button type="submit" title="{word}" aria-label="Set to {word}" data-mode="{mode}">{icon}<i>{word}</i></button></form>'
            )
    cls = "seg two" if len(parts) == 2 else "seg"
    return f'<span class="{cls}" role="group">{"".join(parts)}</span>'


def _modes_for(group: str) -> tuple[str, ...]:
    # Send is capped at human approval and can never be set to allow.
    return ("deny", "ask") if group == "Send" else ("allow", "ask", "deny")


def _uncontrollable(row: dict, name: str) -> tuple[str, str] | None:
    """The explanation and the frozen control for a row no setting here can change."""
    if row.get("provider_block_reason"):
        return row["provider_block_reason"], '<span class="floor">Blocked by Microsoft permissions</span>'
    if row.get("provider_blocks_send"):
        return (
            "Microsoft has not granted this app permission to send. No setting here can turn it on.",
            '<span class="floor">Blocked by Microsoft permissions</span>',
        )
    if not row["floor_permits"]:
        if name in ("send_message", "send_draft"):
            why = "This instance was started with sending switched off and no setting here can turn it on."
        else:
            why = "Switched off at the deploy floor for this instance; it cannot be changed here."
        return why, '<span class="floor">Off on this instance</span>'
    return None


def _perm_row(name: str, why: str, control: str, *, row_id: str, lead: str = "") -> str:
    title = ACTION_COPY.get(name, (name, ""))[0]
    text = f"{lead} · {why}" if lead and why else (lead or why)
    why_html = (
        f'<span class="why">'
        f'{f"<b>{html.escape(lead)}</b>" if lead else ""}'
        f'{" · " if lead and why else ""}{html.escape(why)}</span>'
        if text
        else ""
    )
    # A screen reader hears which action a picker belongs to, not 104 identical "Set to Ask me".
    label = html.escape(title, quote=True)
    control = control.replace('role="group">', f'role="group" aria-label="{label}">').replace(
        'aria-label="Set to ', f'aria-label="Set {label} to '
    )
    return (
        f'<div class="perm" {search_attrs(html.unescape(row_id), title, name + " " + text)} data-action="{html.escape(name, quote=True)}">'
        f'<span class="name">{html.escape(title)}</span>'
        f'{why_html}<span class="ctl">{control}</span></div>'
    )


def _group_html(label: str, rows_html: list[str]) -> str:
    return f'<section class="group"><h3 class="sc">{label}</h3>{"".join(rows_html)}</section>' if rows_html else ""


def _default_block(defaults: list[dict]) -> str:
    """The one place almost every change is made: what every mailbox does."""
    by_action = {row["action"]: row for row in defaults}
    groups: list[str] = []
    for label, names in GROUPS:
        rows_html: list[str] = []
        for name in names:
            row = by_action.get(name)
            if row is None:
                continue
            why = ACTION_COPY.get(name, (name, ""))[1]
            blocked = _uncontrollable(row, name)
            if blocked is not None:
                why, control = blocked
            else:
                hidden = (
                    f'<input type="hidden" name="csrf" value="{html.escape(row["csrf"], quote=True)}">'
                    f'<input type="hidden" name="action" value="{html.escape(name, quote=True)}">'
                )
                control = segmented(
                    row["effective"], _modes_for(label), hidden, "/settings/permissions/default"
                )
            rows_html.append(_perm_row(name, why, control, row_id=f"perm-default-{name}"))
        groups.append(_group_html(label, rows_html))
    return (
        f'<article class="account every" {search_attrs("every-mailbox", "Every mailbox")}>'
        '<header><h2 class="addr">Every mailbox</h2></header>'
        '<p class="note">What the agent may do in every mailbox you have connected. '
        'A mailbox exception that matches this setting is removed automatically. '
        'Change a mailbox below only where it should differ.</p>'
        + "".join(groups)
        + "</article>"
    )


def _mailbox_permissions(account: dict, aid: str, focus: str = "") -> str:
    """Exceptions in the open; everything that follows the default behind one fold."""
    exceptions: dict[str, list[str]] = {label: [] for label, _ in GROUPS}
    followers: dict[str, list[str]] = {label: [] for label, _ in GROUPS}
    by_action = {row["action"]: row for row in account["rows"]}
    for label, names in GROUPS:
        for name in names:
            row = by_action.get(name)
            if row is None:
                continue
            why = ACTION_COPY.get(name, (name, ""))[1]
            row_id = f"perm-{aid}-{html.escape(name, quote=True)}"
            blocked = _uncontrollable(row, name)
            if blocked is not None:
                blocked_why, control = blocked
                # What this provider cannot do is this mailbox's own difference, so it is stated
                # in the open. A deploy floor is the same on every mailbox and stays in the fold.
                lane = (
                    exceptions
                    if row.get("provider_block_reason") or row.get("provider_blocks_send")
                    else followers
                )
                lane[label].append(_perm_row(name, blocked_why, control, row_id=row_id))
                continue
            hidden = (
                f'<input type="hidden" name="csrf" value="{html.escape(row["csrf"], quote=True)}">'
                f'<input type="hidden" name="account_id" value="{aid}">'
                f'<input type="hidden" name="action" value="{html.escape(name, quote=True)}">'
            )
            control = segmented(row["effective"], _modes_for(label), hidden)
            if row.get("override") is None:
                followers[label].append(_perm_row(name, why, control, row_id=row_id))
                continue
            follow = (
                '<form method="post" action="/settings/permissions/follow-default">'
                f'<input type="hidden" name="csrf" value="{html.escape(row["follow_csrf"], quote=True)}">'
                f'<input type="hidden" name="account_id" value="{aid}">'
                f'<input type="hidden" name="action" value="{html.escape(name, quote=True)}">'
                '<button type="submit" class="revert" title="Drop this exception and follow the default">Follow default</button></form>'
            )
            exceptions[label].append(
                _perm_row(
                    name,
                    "",
                    control + follow,
                    row_id=row_id,
                    lead=f"Default: {MODE_WORDS[row['default']]}",
                )
            )
    open_html = "".join(_group_html(label, exceptions[label]) for label, _ in GROUPS)
    fold_html = "".join(_group_html(label, followers[label]) for label, _ in GROUPS)
    if not open_html:
        open_html = '<p class="note">No exceptions: this mailbox follows the default for every action.</p>'
    if fold_html:
        opened = ' open' if focus and f'id="{html.escape(focus, quote=True)}"' in fold_html else ""
        fold_html = (
            f'<details class="perms"{opened}><summary>Make an exception for this mailbox</summary>'
            '<p class="note">An exception only stays while it differs from the general setting.</p>'
            + fold_html
            + "</details>"
        )
    return open_html + fold_html


def render_settings(
    connect_csrf: str,
    accounts: list[dict],
    *,
    defaults: list[dict] | None = None,
    microsoft_csrf: str = "",
    notice: str = "",
    theme: str = "system",
    focus: str = "",
) -> str:
    """accounts: dicts with keys address, label, id, enabled, disconnect_csrf, revoke_csrf,
    rows: list of dicts(action, effective, default, override, floor_permits, csrf, follow_csrf).
    defaults: the same rows for every mailbox, without account or override keys."""
    connect = (
        f'<form class="connect" {search_attrs("connect-gmail", "Connect a Gmail account")} method="post" action="/oauth/gmail/start">'
        f'<input type="hidden" name="csrf" value="{html.escape(connect_csrf, quote=True)}">'
        '<button type="submit" class="btn">Connect a Gmail account</button></form>'
        f'<form class="connect" {search_attrs("connect-microsoft", "Connect a Microsoft 365 / Outlook mailbox")} method="post" action="/oauth/microsoft/start">'
        f'<input type="hidden" name="csrf" value="{html.escape(microsoft_csrf, quote=True)}">'
        '<button type="submit" class="btn">Connect a Microsoft 365 / Outlook mailbox</button></form>'
    )
    legend = (
        '<p class="legend">'
        f'<span class="k allow">{MODE_ICONS["allow"]}Always allow</span>'
        f'<span class="k ask">{MODE_ICONS["ask"]}Ask me</span>'
        f'<span class="k deny">{MODE_ICONS["deny"]}Blocked</span>'
        '<span class="legend-note">Ask me prompts you in the app you are working in when it can, '
        'and otherwise holds the action on this page, with a notification, until you come back.</span>'
        '</p>'
    )
    sections: list[str] = []
    for account in accounts:
        label = account.get("label", "")
        addr = html.escape(account["address"])
        if label:
            addr += f' <span class="label">{html.escape(label)}</span>'
        aid = html.escape(account["id"], quote=True)
        revoke = (
            '<details class="confirm"><summary>Revoke at Google\u2026</summary><div class="confirm-body">'
            "<p>This removes the app's access in your Google account and disconnects the mailbox. "
            "It cannot be undone: to use this mailbox again you would connect it from the start.</p>"
            f'<form method="post" action="/settings/accounts/{aid}/revoke">'
            f'<input type="hidden" name="csrf" value="{html.escape(account["revoke_csrf"], quote=True)}">'
            '<button type="submit" class="btn">Yes, revoke at Google</button></form></div></details>'
        )
        microsoft = account.get("provider") == "microsoft"
        if microsoft:
            revoke = '<a class="quiet" href="https://myapplications.microsoft.com/">Manage Microsoft consent</a>'
        if not account["enabled"]:
            sections.append(
                f'<article class="account off" {search_attrs("mailbox-" + account["id"], account["address"], f"Disconnected Revoke Manage consent {label}".strip())}><header><h2 class="addr">{addr}</h2><div class="acts">{revoke}</div></header>'
                + ("<p class=\"note\">Disconnected. To remove the organisation's grant, manage Microsoft consent or ask your administrator.</p></article>" if microsoft else
                   "<p class=\"note\">Disconnected. Google still lists this app on the account until the grant is revoked.</p></article>")
            )
            continue
        disconnect = (
            f'<form method="post" action="/settings/accounts/{aid}/disconnect">'
            f'<input type="hidden" name="csrf" value="{html.escape(account["disconnect_csrf"], quote=True)}">'
            '<button type="submit" class="quiet">Disconnect</button></form>'
        )
        sections.append(
            f'<article class="account" {search_attrs("mailbox-" + account["id"], account["address"], f"Disconnect Revoke Manage consent {label}".strip())}><header><h2 class="addr">{addr}</h2><div class="acts">{disconnect}{revoke}</div></header>'
            + _mailbox_permissions(account, aid, focus) + "</article>"
        )
    if sections:
        body = (
            "<h1>Mailboxes</h1>"
            + legend
            + (_default_block(defaults) if defaults else "")
            + "".join(sections)
            + connect
        )
    else:
        body = (
            "<h1>Mailboxes</h1>"
            '<p class="lede">Connect a mailbox and choose what the agent may do with it.</p>'
            '<p class="empty">No mailboxes yet.</p>'
            + connect
        )
    if notice:
        body = f'<p class="note" role="alert">{html.escape(notice)}</p>' + body
    return shell("Settings", body, current="/settings", theme=theme, front=True)


# What approving does, where the Settings wording describes the setting rather than the moment of saying yes.
APPROVAL_COPY: dict[str, str] = {
    "send_message": "Sends the message as soon as you approve. It cannot be recalled.",
    "send_draft": "Sends the draft as soon as you approve. It cannot be recalled.",
}


# The apps that ask the user themselves, by the name they give (MAIL_AGENT_TRUSTED_HOSTS).
APP_NAMES = {"claude-code": "Claude Code"}


def _and_list(words: list[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def _time_left(seconds: int) -> str:
    minutes = max(1, seconds // 60)
    hours, rest = divmod(minutes, 60)
    return f"{hours} h {rest} min left" if hours and rest else f"{hours} h left" if hours else f"{rest} min left"


def _allowed_section(grants: list[dict], current: int) -> str:
    """What an agent may do without asking, in one chat, until a time: the owner's one yes for a job."""
    if not grants:
        return ""
    rows: list[str] = []
    for grant in grants:
        gid = html.escape(grant["grant_id"], quote=True)
        names = [plain_action(action) for action in grant["actions"]]
        doing = _and_list(names[:1] + [name[:1].lower() + name[1:] for name in names[1:]])
        where = _and_list([f"<code>{html.escape(address)}</code>" for address in grant["addresses"]])
        app = APP_NAMES.get(grant["client"].casefold(), grant["client"])
        until = time.strftime("%H:%M", time.localtime(int(grant["expires_at"])))
        since = time.strftime("%H:%M", time.localtime(int(grant["created_at"])))
        rows.append(
            f'<article class="grant" {search_attrs("grant-" + grant["grant_id"], "Allowed for a chat · " + ", ".join(grant["addresses"]), doing + " " + grant["job"])}>'
            f'<p class="what">{MODE_ICONS["allow"]}<b>{html.escape(doing)}</b> in {where}</p>'
            f'<p class="said">The agent said <q>{html.escape(grant["job"])}</q></p>'
            f'<p class="exp">One {html.escape(app)} chat · since {since} · until {until} '
            f'<span class="left">({_time_left(int(grant["expires_at"]) - current)})</span></p>'
            f'<div class="decide"><form method="post" action="/approvals/grants/{gid}/end">'
            f'<input type="hidden" name="csrf" value="{html.escape(grant["end_csrf"], quote=True)}">'
            f'<button type="submit" class="btn ink" aria-label="End now: {html.escape(doing, quote=True)}">End now</button></form></div></article>'
        )
    return (
        '<section class="allowed" id="allowed"><h2 class="sc">Allowed for a chat</h2>'
        '<p class="note">You said yes once in a chat, so the agent does these there without asking each time. '
        'Never a send, and Blocked stays blocked. Each ends at its time; end it sooner here.</p>'
        + "".join(rows) + "</section>"
    )


def render_approvals(
    items: list[dict], *, grants: list[dict] | None = None, now: int | None = None, theme: str = "system"
) -> str:
    """items: dicts with keys approval_id, action, address, recipients, resource, expires_at,
    approve_csrf, reject_csrf, subject, body, new_recipient (bool or None when no display).
    grants: dicts with keys grant_id, client, job, created_at, expires_at, addresses, actions, end_csrf."""
    current = int(time.time() if now is None else now)
    cards: list[str] = []
    for item in items:
        pid = html.escape(item["approval_id"], quote=True)
        minutes = max(0, (int(item["expires_at"]) - current) // 60)
        expiry = f"expires in {minutes} min" if minutes else "expiring now"
        flag = '<span class="flag">new recipient</span>' if item.get("new_recipient") else ""
        subject = item.get("subject")
        subj_html = f'<p class="subj">{html.escape(subject)}</p>' if subject else ""
        details = ""
        if subject is not None and item.get("body") is not None:
            details = (
                "<details><summary>Message</summary><dl class=\"meta\">"
                f'<dt>Recipient not seen before</dt><dd>{"Yes" if item.get("new_recipient") else "No"}</dd>'
                f"<dt>Untrusted subject</dt><dd><pre>{html.escape(subject)}</pre></dd>"
                f"<dt>Untrusted body</dt><dd><pre>{html.escape(item['body'])}</pre></dd>"
                "</dl></details>"
            )
        meta = (
            "<details><summary>Details</summary><dl class=\"meta\">"
            f"<dt>Action</dt><dd><code>{html.escape(item['action'])}</code></dd>"
            f"<dt>Account</dt><dd><code>{html.escape(item['address'])}</code></dd>"
            f"<dt>Recipients</dt><dd>{html.escape(item['recipients'])}</dd>"
            f"<dt>Resource</dt><dd>{html.escape(item['resource'])}</dd>"
            f"<dt>Expires</dt><dd>{time.strftime('%H:%M', time.localtime(int(item['expires_at'])))}</dd>"
            "</dl></details>"
        )
        approve = (
            f'<form method="post" action="/approvals/{pid}/approve">'
            f'<input type="hidden" name="csrf" value="{html.escape(item["approve_csrf"], quote=True)}">'
            '<button type="submit" class="btn fill">Approve once</button></form>'
        )
        if item.get("always_csrf"):
            approve += (
                f'<form method="post" action="/approvals/{pid}/approve-always">'
                f'<input type="hidden" name="csrf" value="{html.escape(item["always_csrf"], quote=True)}">'
                f'<button type="submit" class="btn" title="Approve this and set {html.escape(plain_action(item["action"]))} to Always allow for this mailbox">Always allow in this mailbox</button></form>'
            )
        reject = (
            f'<form method="post" action="/approvals/{pid}/reject">'
            f'<input type="hidden" name="csrf" value="{html.escape(item["reject_csrf"], quote=True)}">'
            '<button type="submit" class="btn ink">Reject</button></form>'
        )
        does = APPROVAL_COPY.get(item["action"]) or ACTION_COPY.get(item["action"], ("", ""))[1]
        does_html = f'<p class="does">{html.escape(does)}</p>' if does else ""
        who_html = f'<p class="who">{html.escape(item["recipients"])}{flag}</p>' if item["recipients"] != "none" else ""
        if not subj_html and item.get("about"):
            subj_html = f'<p class="subj">{html.escape(item["about"])}</p>'
        cards.append(
            f'<article class="pend" {search_attrs("approval-" + item["approval_id"], plain_action(item["action"]) + " · " + item["address"], " ".join(str(item.get(key) or "") for key in ("action", "recipients", "resource", "subject", "body", "about")))}>'
            + f'<p class="what"><b>{html.escape(plain_action(item["action"]))}</b> in <code>{html.escape(item["address"])}</code></p>'
            + does_html
            + who_html
            + subj_html
            + f'<p class="exp">{expiry}</p>{details}{meta}'
            + f'<div class="decide">{approve}{reject}</div></article>'
        )
    if cards:
        body = "<h1>Waiting for you</h1>" + "".join(cards)
    else:
        body = (
            "<h1>Waiting for you</h1>"
            '<p class="empty">Nothing is waiting.</p>'
        )
    body += _allowed_section(grants or [], current)
    return shell("Approvals", body, current="/approvals", theme=theme)


def message_page(title: str, text: str, *, current: str = "/settings") -> str:
    back = "Settings" if current == "/settings" else "Approvals"
    return shell(
        title,
        f"<h1>{html.escape(title)}</h1><div class=\"msg\">{html.escape(text)}</div>"
        f'<p><a href="{current}">Return to {back}</a></p>',
        current=current,
    )
