"""Header geometry and tab selection across page widths."""
import math
import re
from pathlib import Path

import pytest

from mail_agent import brand, pages
from test_v1_page_identity import human_client  # noqa: F401

CSS = (Path(pages.__file__).parent / "static/mail-agent.css").read_text()
V28 = CSS[CSS.index("/* v2.8 header"):]


def block(source: str, at: int) -> str:
    """A block's text from `at` through the `}` matching the first `{` after it."""
    assert at > -1, "block not found"
    depth = 0
    for i in range(source.index("{", at), len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[at:i + 1]
    raise AssertionError("unclosed block")


def rule(source: str, selector: str) -> dict[str, str]:
    """The declarations of the first rule whose selector is exactly `selector`."""
    for lead in ("\n", "  ", "{"):
        at = source.find(f"{lead}{selector}{{")
        if at > -1:
            break
    assert at > -1, f"no rule for {selector}"
    body = block(source, at + len(lead))
    inner = re.sub(r"/\*.*?\*/", "", body[body.index("{") + 1:-1], flags=re.S)
    out = {}
    for decl in re.split(r";(?![^(]*\))", inner):
        if ":" in decl:
            key, value = decl.split(":", 1)
            out[key.strip()] = value.strip()
    return out


def num(expr: str, values: dict[str, float]) -> float:
    """A number out of calc() arithmetic, with var() substituted and min/max/tan/atan2 evaluated."""
    text = expr
    for _ in range(8):
        text = re.sub(r"var\((--[\w-]+)\)", lambda m: f"({values[m.group(1)]})", text)
    text = text.replace("calc(", "(")
    text = re.sub(r"(\d*\.?\d+)px", r"\1", text)
    text = re.sub(r"(\d*\.?\d+)rem", r"(\1*16)", text)
    assert re.fullmatch(r"[\d\s.+\-*/(),a-z]+", text), f"not plain arithmetic: {text}"
    return eval(text, {"__builtins__": {}}, {"min": min, "max": max, "tan": math.tan, "atan2": math.atan2})


HELD = block(V28, V28.index("@supports (animation-timeline:scroll()){"))
ROOT = rule(V28, ":root")
FRONT = rule(HELD, ":root:has(.mast.front)")
PHONE_ROOM = re.search(r"@media \(max-width:560px\)\{:root:has\(\.mast\.front\)\{--hroom:([^}]+)\}\}", HELD).group(1)
RIDE = re.search(r"@keyframes mast-ride\{to\{translate:0 ([^;]+);scale:1\}\}", V28).group(1)
RIDERS = ".mast .brand,.mast .bar-tools,.mast::after,.find-panel"
RIDE_DECL = "animation:mast-ride linear forwards;animation-timeline:scroll(root);animation-range:0 var(--travel)"


def tokens(width: int, front: bool) -> dict[str, float]:
    """What a screen `width` wide computes, on Settings (front) or any other page."""
    phone = width <= 560
    name = 24 if width <= 640 else 30
    t = {"--line-w": 2.0, "--logo": float(ROOT["--logo"]), "--name-size": name}
    t["--lc"] = num(ROOT["--lc"], t)
    for key in ("--cap", "--air", "--air-held"):
        t[key] = num(ROOT[key], t)
    t["--h0"], t["--hE"] = 1.0, 0.0
    if front:
        room = (PHONE_ROOM if phone else FRONT["--hroom"]).replace("100vw", str(width))
        t["--hroom"] = num(room, t)
        for key in ("--hbw", "--h0", "--hE"):
            t[key] = num(FRONT[key], t)
    for key in ("--travel", "--mast-h", "--mast-stuck"):
        t[key] = num(ROOT[key], t)
    return t



def test_the_tab_mark_is_settled_no_switch_is_left():
    assert not hasattr(brand, "TRY_LOOKS")
    assert "data-try" not in CSS and "data-try" not in Path(pages.__file__).read_text()
    for gone in ("ribbon", 'highlight"', "tab-sway"):
        assert gone not in CSS, gone


@pytest.mark.parametrize("route", ["/settings", "/approvals", "/search"])
def test_every_page_has_the_persons_line_and_tab_words_that_keep_their_width(human_client, route):
    page = human_client.get(route).text
    assert "data-try" not in re.search(r"<html\b[^>]*>", page).group()
    assert re.search(r'<header class="mast(?: front)?"><i class="here" aria-hidden="true"></i><div class="brand">', page)
    for href, word in (("/settings", "Settings"), ("/approvals", "Approvals")):
        assert re.search(rf'<a href="{href}"( aria-current="page")?><span class="tl" data-t="{word}">{word}</span></a>', page)


def test_header_uses_fixed_geometry_without_selector_overrides():
    assert ROOT["--logo"] == "1.12"
    assert rule(V28, ".mast .bd") == {"font-weight": "400", "color": "var(--quiet)"}
    for question in ("line", "hero", "logo", "name"):
        assert f"data-try-{question}" not in CSS
    # The fixed header has no sticky-position fallback.
    for gone in ("position:sticky", "--mast-rise", "--mast-scale", "--mast-settle", "--hero", "--hrt", "--name-em",
                 "mast-mark", "mast-name", "mast-hero", "mast-lift", "border-image"):
        assert gone not in CSS, gone


# --- the line ----------------------------------------------------------------------------------------------------

def test_the_line_is_the_websites_two_colour_line_the_columns_width():
    layer = rule(V28, ".mast::after")
    assert layer["background"].startswith("linear-gradient(90deg,var(--human) 0 50%,var(--machine) 50%) 50% 100%/100% var(--line-w) no-repeat")
    assert layer["bottom"] == "calc(-1 * var(--line-w))" and ROOT["--line-w"] == "2px"
    assert rule(HELD, ".mast::after")["background-size"] == "calc(100% - 2 * var(--gut)) var(--line-w),auto"
    assert ROOT["--gut"] == "max(1.25rem,calc((100% - 49.5rem) / 2))"  # .wrap: 52rem less its 1.25rem sides
    assert re.search(r"@media \(max-width:560px\)\{:root\{--gut:1rem\}\}", V28)
    # a phone's tab bar is topped by it too, the column's width
    assert "linear-gradient(90deg,var(--human) 0 50%,var(--machine) 50%) 50% 0/calc(100% - 2rem) var(--line-w)" in V28


# --- fixed, one ride, held ---------------------------------------------------------------------------------------

def test_the_header_is_fixed_so_a_bounce_past_the_end_never_takes_it_away():
    mast = rule(HELD, ".mast")
    assert (mast["position"], mast["top"], mast["left"], mast["right"]) == ("fixed", "0", "0", "0")
    assert mast["height"] == "var(--mast-h)"
    assert mast["padding-left"] == mast["padding-right"] == "var(--gut)"
    assert mast["align-content"] == "flex-end", "without text-box the row overflows upwards, never under the line"
    # The box itself never moves: on a phone the tab bar is fixed inside it, and a transformed box would carry it.
    for key in ("transform", "translate", "scale", "animation"):
        assert key not in mast
    assert not re.search(r"(^|[\s,}])\.mast\{[^}]*animation", CSS)
    # the page keeps the header's room, the title as far under the line as before
    assert rule(HELD, ".mast ~ main")["padding-top"] == "calc(var(--mast-h) + var(--line-w) / 2)"


def test_every_part_rides_up_with_the_page_on_one_range_then_holds():
    assert f"\n  {RIDERS}{{{RIDE_DECL}}}" in HELD
    # the tabs ride where they stand on the line, never in a phone's tab bar
    assert f"@media (min-width:561px){{.mast .nav{{{RIDE_DECL}}}}}" in HELD
    assert re.findall(r"animation:mast-ride", CSS) and "ease" not in RIDE_DECL
    for width, front in ((402, False), (402, True), (1440, False), (1440, True)):
        t = tokens(width, front)
        assert -num(RIDE, t) == t["--travel"], "the distance ridden is the scroll it takes: 1:1"
        # held, what stays is the rest header less its ride: 14px of air, the capitals, 10px, the line
        assert abs(t["--mast-h"] + t["--line-w"] - t["--travel"] - t["--mast-stuck"]) < 1e-9
    assert tokens(1440, False)["--mast-stuck"] == 47
    assert abs(tokens(402, False)["--mast-stuck"] - 42.8) < 1e-9
    assert tokens(402, False)["--travel"] == tokens(1440, False)["--travel"] == 14
    assert "html{scroll-padding-top:calc(var(--mast-stuck) + 1rem)}" in HELD


def test_held_the_name_keeps_its_size_so_it_sits_as_near_the_line_as_at_rest():
    assert ROOT["--h0"] == "1" and ROOT["--air-held"] == "14px"
    assert re.search(r"@keyframes mast-ride\{to\{[^}]*scale:1\}\}", V28)
    assert ROOT["--cap"] == "calc(var(--name-size) * .7)"  # Literata's capitals, measured 21px at 30px in Chrome 154


def test_the_ride_is_the_pages_own_scroll_and_survives_reduced_motion():
    assert "@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important" in CSS
    important = RIDE_DECL.replace(";", "!important;") + "!important"
    assert f"{RIDERS}{{{important}}}" in HELD
    assert f".mast .nav{{{important}}}" in HELD
    assert re.search(r"@media \(prefers-reduced-motion:reduce\)\{:root:has\(\.mast\.front\)\{--h0:1\}\}", HELD)


# --- Settings, the front page ------------------------------------------------------------------------------------

@pytest.mark.parametrize("width", [375, 390, 402, 600, 800, 1100, 1440])
def test_settings_name_starts_as_large_as_its_row_allows_and_lands_on_the_line(width):
    t = tokens(width, True)
    h0, lc, travel = t["--h0"], t["--lc"], t["--travel"]
    assert 1 <= h0 <= 2
    assert t["--hbw"] * h0 <= t["--hroom"] + 1e-9, "the whole name fits its room"
    if width <= 560:
        assert abs(t["--hroom"] - (width - 32 - 61)) < 1e-9, "the column less the lens and the toggle and 12px"
    # At every moment of the ride the point where the mark meets the line (lc under the baseline) is on the line,
    # which has ridden p * travel: translate and scale run on the same progress.
    brand_rule = rule(HELD, ".mast .brand")
    assert brand_rule["transform-origin"] == "0 100%" and brand_rule["scale"] == "var(--h0)"
    ty0 = num(brand_rule["translate"].removeprefix("0 "), t)
    for p in (0, 0.25, 0.5, 0.75, 1):
        ty, s = ty0 + (-travel - ty0) * p, h0 + (1 - h0) * p
        assert abs(ty + s * lc - lc + p * travel) < 1e-9, f"on the line at {p}"
    # the room above grows by the taller of the mark (its Castor logo's top) and the capitals, over the line
    mark_top = (10 + 0.73 * t["--name-size"]) * 1.0842 * 1.12 * 0.9217
    assert abs(t["--hE"] - max(mark_top, t["--cap"] + lc) * (h0 - 1)) < 1e-9


def test_settings_numbers_match_what_chrome_drew():
    # At a 30px title size in Chrome 154: the brand at size 1 is 332.24px wide at 30px (mark 66.85, gap
    # 18, "Casella Mail Agent*" 247.39) and the Castor logo's top stands 35.70px over the line's middle; the tabs,
    # the lens and the toggle take 201.77px of the row.
    wide, phone = tokens(1440, True), tokens(390, True)
    assert abs(wide["--hbw"] - 332.24) < 0.05
    assert abs((10 + 0.73 * 30) * 1.0842 * 1.12 * 0.9217 - 35.70) < 0.02
    assert abs(wide["--hroom"] - (792 - 201.77 - 24)) < 0.5
    assert 1.69 < wide["--h0"] < 1.72 and 1.09 < phone["--h0"] < 1.11


def test_on_a_phone_the_lens_and_toggle_stand_beside_the_name_on_its_baseline():
    assert "@media (max-width:560px){.mast .bar-tools{translate:0 calc(var(--lc) * (1 - var(--h0)))}}" in HELD
    assert rule(HELD, ".mast .brand")["translate"] == "0 calc(var(--lc) * (1 - var(--h0)))", "the same lift"
    assert "@media (max-width:560px){\n  .mast .bar-tools{margin-left:auto}" in V28
    # each drawing's centre the toggle disc's radius over the baseline: inside the x-height, never above it
    bottom = re.search(r"calc\([^)]*\)", rule(V28, ".mast .bar-tools")["margin"]).group()
    assert abs(num(bottom, {}) + 29.6 / 2 - 18.4 * 6.15 / 24) < 1e-9
    assert "@property --hroom{syntax:'<length>';inherits:true;initial-value:0px}" in V28
    assert "@property --hbw{syntax:'<length>';inherits:true;initial-value:1px}" in V28


# --- the tab you are on ------------------------------------------------------------------------------------------

def test_the_tab_you_are_on_is_an_olive_knot_on_the_line_with_the_persons_line_running_to_it():
    assert "--between:#667D2F" in CSS
    t = {"--line-w": 2}
    knot = rule(V28, ".nav a[aria-current]::after")
    assert knot["background"] == "var(--between)" and "var(--paper)" in knot["box-shadow"] and knot["border-radius"] == "50%"
    assert num(knot["height"], t) == 8
    assert -num(knot["bottom"], t) - 4 == 1, "centred on the line (its middle 1px under the tab's box)"
    # In a phone's tab bar the tab's box reaches up to the bar's line (a finger's whole bar), and the knot is set from it.
    v30 = CSS[CSS.index("/* v3.0 shell"):]
    assert "@media (max-width:560px){.mast .nav a{padding:14px 0 10px;margin:-10px 0 -10px}}" in v30
    phone_top = re.search(r"@media \(max-width:560px\)\{\.nav a\[aria-current\]::after\{top:([^;]+);bottom:auto\}\}", V28).group(1)
    assert num(phone_top, t) + 4 == 1, "centred on the tab bar's line, at the top of the tab's taller box"
    # The person's line: the tab you are on is the anchor; terracotta from the line's start to the knot's middle.
    assert "\n.nav a[aria-current]{anchor-name:--here}" in V28
    wide = block(V28, V28.index("@media (min-width:561px){\n  .mast:has(> .here)"))
    here = rule(wide, ".mast .here")
    assert [here["top"], here["left"], here["height"], here["background"]] == ["100%", "var(--line-x0,0px)", "var(--line-w)", "var(--human)"]
    assert "right:50%;right:anchor(--here center,50%)" in V28, "half and half without anchors"
    assert ".mast:has(> .here)::after{background-image:linear-gradient(var(--machine),var(--machine))}" in V28
    assert ".mast .nav::before{content:\"\";position:absolute;top:0;left:1rem;right:50%;right:anchor(--here center,50%);height:var(--line-w);background:var(--human)" in V28


def test_the_knot_draws_out_as_it_travels_and_the_persons_line_slides_with_it():
    assert "\n  ::view-transition-image-pair(mast-current){animation:tab-stretch var(--t-move) linear both}" in V28
    assert "html.knot-arrives::view-transition-image-pair(mast-current){animation:none}" in V28
    frames = [(int(at), float(x), float(y)) for at, x, y in re.findall(r"(\d+)%\{scale:([\d.]+) ([\d.]+)", block(V28, V28.index("@keyframes tab-stretch")))]
    longest = max(frames, key=lambda f: f[1])
    assert longest[1] >= 3.5 and longest[2] < 0.8 and 40 < longest[0] < 60, longest
    assert frames[-1] == (100, 1.0, 1.0)
    assert ".mast .here{view-transition-name:mast-here}" in V28
    assert "::view-transition-group(mast-here){animation-duration:var(--t-move);animation-timing-function:var(--ease)}" in V28
    assert "--t-move:450ms" in CSS, "the logbook's clock"


def test_the_tab_words_read_like_the_logbooks():
    v30 = CSS[CSS.index("/* v3.0 shell"):]
    assert ":root{--tab:light-dark(#3B3731,#C2BDB4)}" in v30
    assert ".nav a[aria-current] .tl{font-weight:700}" in v30
    assert '.nav .tl::after{content:attr(data-t) / "";height:0;overflow:hidden;visibility:hidden;font-weight:700;' in v30
    assert "@media (min-width:1101px){.mast .nav{font-size:14px;letter-spacing:.01em}}" in v30


def test_pages_turn_with_the_header_travelling():
    assert "@view-transition{navigation:auto}" in V28
    assert ".mast::after{view-transition-name:mast}" in V28, "the line glides between pages"
    for name in ("mast", "mast-brand", "mast-nav", "mast-tools", "mast-current", "page"):
        assert CSS.count(f"view-transition-name:{name}}}") == 1


def test_the_name_and_what_it_is_are_separate_and_only_settings_is_the_front_page(human_client):
    for route, front in (("/settings", True), ("/approvals", False), ("/search", False)):
        page = human_client.get(route).text
        assert '<span class="bn">Casella</span> <span class="bd">Mail Agent</span><span class="star" aria-hidden="true">*</span>' in page
        assert ('<header class="mast front">' in page) is front
        assert ('<header class="mast">' in page) is not front
        assert page.count("<main>") == 1 and "<main>" in page.split("</header>", 1)[1]
