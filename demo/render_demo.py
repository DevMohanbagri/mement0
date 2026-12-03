#!/usr/bin/env python3
"""
Mement0 Terminal Demo Renderer (2560x1440 @ 60fps MP4 + 1280x720 HD GIF).

Clean, restrained native Linux terminal presentation using JetBrains Mono,
flat matte dark surfaces, authentic ANSI colors, and zero visual gimmicks.
"""

from __future__ import annotations

import multiprocessing as mp
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from PIL import Image, ImageDraw, ImageFont

W, H = 2560, 1440
FPS = 60
DURATION = 30.0
TOTAL_FRAMES = int(FPS * DURATION)

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_MP4 = REPO_ROOT / "docs" / "demo.mp4"
OUT_GIF = REPO_ROOT / "docs" / "demo.gif"

FONT_MONO_REG = "/usr/share/fonts/TTF/JetBrainsMonoNerdFont-Regular.ttf"
FONT_MONO_BOLD = "/usr/share/fonts/TTF/JetBrainsMonoNerdFont-Bold.ttf"
FONT_SANS_REG = "/usr/share/fonts/noto/NotoSans-Regular.ttf"
FONT_SANS_MED = "/usr/share/fonts/noto/NotoSans-Medium.ttf"
FONT_SANS_BOLD = "/usr/share/fonts/noto/NotoSans-Bold.ttf"

# Flat, natural Linux terminal palette (One Dark / matte charcoal, zero neon glow)
CANVAS_BG = (24, 25, 28)       # Matte neutral charcoal backdrop
TERM_BG = (16, 17, 19)         # True dark terminal background
TERM_BAR = (21, 22, 25)        # Subtle header bar
BORDER = (46, 48, 54)          # Quiet 1px hairline border
BORDER_ACTIVE = (92, 138, 168) # Calm muted blue-cyan focus border

TEXT_MAIN = (224, 226, 232)    # Crisp off-white
TEXT_MUTED = (140, 145, 156)   # Neutral gray
TEXT_DIM = (96, 100, 110)      # Subtle dim gray
WHITE = (242, 244, 248)

# Authentic muted ANSI terminal colors
ANSI_GREEN = (132, 196, 148)
ANSI_RED = (218, 112, 118)
ANSI_YELLOW = (224, 188, 116)
ANSI_CYAN = (108, 182, 206)
ANSI_MAGENTA = (188, 142, 208)

# Subtle diff row tints (quiet, readable)
DIFF_DEL_BG = (52, 24, 27)
DIFF_ADD_BG = (22, 46, 33)
TUI_SEL_BG = (34, 42, 54)

# Clean terminal window geometry
WIN_W, WIN_H = 2320, 1140
WIN_X = (W - WIN_W) // 2
WIN_Y = 200
BAR_H = 60
RADIUS = 8

_CACHE = {}


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def smoothstep(x: float) -> float:
    x = clamp(x)
    return x * x * (3.0 - 2.0 * x)


def blend_rgb(c1: Tuple[int, int, int], c2: Tuple[int, int, int], t: float) -> Tuple[int, int, int]:
    t = clamp(t)
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


def fade_on_bg(fg: Tuple[int, int, int], bg: Tuple[int, int, int], alpha: float) -> Tuple[int, int, int]:
    return blend_rgb(bg, fg, clamp(alpha))


def init_worker() -> None:
    _CACHE["fonts"] = {
        "title": ImageFont.truetype(FONT_MONO_BOLD, 128),
        "title_sm": ImageFont.truetype(FONT_MONO_BOLD, 102),
        "subtitle": ImageFont.truetype(FONT_SANS_REG, 38),
        "sub_mono": ImageFont.truetype(FONT_MONO_REG, 28),
        "tab": ImageFont.truetype(FONT_MONO_REG, 24),
        "tab_bold": ImageFont.truetype(FONT_MONO_BOLD, 24),
        "bar": ImageFont.truetype(FONT_MONO_REG, 23),
        "bar_bold": ImageFont.truetype(FONT_MONO_BOLD, 23),
        "term": ImageFont.truetype(FONT_MONO_REG, 31),
        "term_bold": ImageFont.truetype(FONT_MONO_BOLD, 31),
        "tui": ImageFont.truetype(FONT_MONO_REG, 26),
        "tui_bold": ImageFont.truetype(FONT_MONO_BOLD, 26),
        "tui_sm": ImageFont.truetype(FONT_MONO_REG, 22),
        "cta": ImageFont.truetype(FONT_MONO_BOLD, 34),
        "foot": ImageFont.truetype(FONT_SANS_REG, 26),
    }


def text_size(font: ImageFont.FreeTypeFont, txt: str) -> Tuple[int, int]:
    b = font.getbbox(txt)
    return (b[2] - b[0], b[3] - b[1])


def draw_centered_text(
    d: ImageDraw.ImageDraw,
    cx: int,
    cy: int,
    txt: str,
    font: ImageFont.FreeTypeFont,
    color: Tuple[int, int, int],
) -> None:
    b = font.getbbox(txt)
    w, h = b[2] - b[0], b[3] - b[1]
    d.text((cx - w // 2, cy - h // 2 - b[1]), txt, font=font, fill=color)


def draw_section_tabs(d: ImageDraw.ImageDraw, active_idx: int, alpha: float = 1.0) -> None:
    """Minimal flat section indicator above the terminal window."""
    tabs = ["1. whatif", "2. undo / redo", "3. recall"]
    f_reg = _CACHE["fonts"]["tab"]
    f_bold = _CACHE["fonts"]["tab_bold"]

    gap = 64
    widths = [text_size(f_bold, t)[0] for t in tabs]
    total_w = sum(widths) + gap * (len(tabs) - 1)
    x = (W - total_w) // 2
    y = 104

    for i, label in enumerate(tabs):
        is_act = i == active_idx
        col = fade_on_bg(WHITE if is_act else TEXT_DIM, CANVAS_BG, alpha)
        f = f_bold if is_act else f_reg
        d.text((x, y), label, font=f, fill=col)
        if is_act:
            d.rectangle(
                [x, y + 38, x + widths[i], y + 41],
                fill=fade_on_bg(ANSI_CYAN, CANVAS_BG, alpha),
            )
        x += widths[i] + gap


def draw_terminal_window(d: ImageDraw.ImageDraw, title: str, right_label: str) -> Tuple[int, int]:
    """Flat, restrained native Linux terminal window."""
    # Main window body
    d.rounded_rectangle(
        [WIN_X, WIN_Y, WIN_X + WIN_W, WIN_Y + WIN_H],
        radius=RADIUS,
        fill=TERM_BG,
        outline=BORDER,
        width=2,
    )
    # Header bar
    d.rounded_rectangle(
        [WIN_X + 2, WIN_Y + 2, WIN_X + WIN_W - 2, WIN_Y + BAR_H + 8],
        radius=RADIUS - 2,
        fill=TERM_BAR,
    )
    d.rectangle(
        [WIN_X + 2, WIN_Y + BAR_H - 10, WIN_X + WIN_W - 2, WIN_Y + BAR_H],
        fill=TERM_BAR,
    )
    d.line([(WIN_X + 2, WIN_Y + BAR_H), (WIN_X + WIN_W - 2, WIN_Y + BAR_H)], fill=BORDER, width=1)

    cy = WIN_Y + BAR_H // 2
    f_bar = _CACHE["fonts"]["bar"]

    # Plain path title on left
    tb = f_bar.getbbox(title)
    d.text(
        (WIN_X + 28, cy - (tb[3] - tb[1]) // 2 - tb[1]),
        title,
        font=f_bar,
        fill=TEXT_MUTED,
    )

    # Quiet right-aligned tool name
    if right_label:
        rw, rh = text_size(f_bar, right_label)
        rb = f_bar.getbbox(right_label)
        d.text(
            (WIN_X + WIN_W - 28 - rw, cy - rh // 2 - rb[1]),
            right_label,
            font=f_bar,
            fill=TEXT_DIM,
        )

    return (WIN_X + 46, WIN_Y + BAR_H + 34)


def typed_text(full: str, t: float, t0: float, cps: float = 30.0) -> Tuple[str, bool]:
    if t <= t0:
        return ("", False)
    n = int((t - t0) * cps)
    if n >= len(full):
        return (full, True)
    return (full[:n], False)


def draw_spans(
    d: ImageDraw.ImageDraw,
    x: int,
    y: int,
    spans: List[Tuple[str, Tuple[int, int, int], bool]],
    bg: Tuple[int, int, int] = TERM_BG,
    alpha: float = 1.0,
    font_reg_key: str = "term",
    font_bold_key: str = "term_bold",
    row_bg: Optional[Tuple[int, int, int]] = None,
    row_w: int = 0,
    row_h: int = 44,
) -> int:
    eff_bg = bg
    if row_bg and row_w > 0:
        eff_bg = blend_rgb(bg, row_bg, alpha)
        d.rectangle([x - 12, y - 4, x - 12 + row_w, y - 4 + row_h], fill=eff_bg)
    cx = x
    for txt, col, bold in spans:
        if not txt:
            continue
        f = _CACHE["fonts"][font_bold_key if bold else font_reg_key]
        d.text((cx, y), txt, font=f, fill=fade_on_bg(col, eff_bg, alpha))
        cx += int(f.getlength(txt))
    return cx


def draw_cursor(d: ImageDraw.ImageDraw, x: int, y: int, t: float, alpha: float = 1.0) -> None:
    if int(t * 2.2) % 2 == 0:
        d.rectangle([x + 3, y + 4, x + 19, y + 36], fill=fade_on_bg(TEXT_MAIN, TERM_BG, alpha))


def render_intro(t: float) -> Image.Image:
    """0.0s -> 2.8s: Plain, restrained title card."""
    img = Image.new("RGB", (W, H), CANVAS_BG)
    d = ImageDraw.Draw(img)

    a_in = smoothstep(t / 0.35)
    a_out = 1.0 - smoothstep((t - 2.35) / 0.40)
    a = a_in * a_out

    draw_centered_text(d, W // 2, 575, "mement0", _CACHE["fonts"]["title"], fade_on_bg(WHITE, CANVAS_BG, a))

    draw_centered_text(
        d,
        W // 2,
        695,
        "Dry-run sandboxing, file undo/redo, and searchable terminal history for Linux.",
        _CACHE["fonts"]["subtitle"],
        fade_on_bg(TEXT_MAIN, CANVAS_BG, a),
    )

    draw_centered_text(
        d,
        W // 2,
        782,
        "whatif   ·   undo / redo   ·   recall",
        _CACHE["fonts"]["sub_mono"],
        fade_on_bg(ANSI_CYAN, CANVAS_BG, a),
    )

    return img


def render_whatif(t: float) -> Image.Image:
    """2.8s -> 12.2s: `whatif` preview, diff inspection, and apply."""
    img = Image.new("RGB", (W, H), CANVAS_BG)
    d = ImageDraw.Draw(img)

    a_in = smoothstep((t - 2.8) / 0.28)
    a_out = 1.0 - smoothstep((t - 11.85) / 0.35)
    ca = a_in * a_out

    draw_section_tabs(d, 0, alpha=1.0)
    cx, cy = draw_terminal_window(d, "~/workspace", "mement0")

    lh = 47
    y = cy
    row_w = WIN_W - 84

    cmd_full = "whatif \"sed -i 's/staging/prod/g' config.toml && rm -rf cache/\""
    vis_cmd, _ = typed_text(cmd_full, t, 3.05, cps=34.0)

    spans = [("$ ", ANSI_GREEN, True)]
    if vis_cmd.startswith("whatif"):
        spans.append(("whatif", ANSI_CYAN, True))
        spans.append((vis_cmd[6:], WHITE, False))
    else:
        spans.append((vis_cmd, ANSI_CYAN, True))

    ex = draw_spans(d, cx, y, spans, alpha=ca)
    if t < 5.15:
        draw_cursor(d, ex, y, t, alpha=ca)
    y += lh + 14

    if t >= 5.20:
        out_lines = [
            (
                5.20,
                [
                    ("[mement0 whatif]", WHITE, True),
                    (" backend=kernel-overlayfs exit=0", TEXT_MUTED, False),
                ],
            ),
            (
                5.26,
                [
                    ("Summary (/home/user/workspace): ", TEXT_MAIN, True),
                    ("+0 created", ANSI_GREEN, False),
                    (", ", TEXT_MUTED, False),
                    ("~1 modified", ANSI_YELLOW, False),
                    (", ", TEXT_MUTED, False),
                    ("-2 deleted", ANSI_RED, False),
                ],
            ),
            (5.32, [("  ~  modified     config.toml (148 B -> 145 B)", ANSI_YELLOW, False)]),
            (5.36, [("  -  deleted      cache/session.tmp", ANSI_RED, False)]),
            (5.40, [("  -  rmdir        cache", ANSI_RED, False)]),
        ]
        for ts, sp in out_lines:
            if t >= ts:
                draw_spans(d, cx, y, sp, alpha=ca)
                y += lh

    if t >= 5.55:
        y += 10
        p1 = [
            ("Apply these changes to real filesystem? ", TEXT_MAIN, False),
            ("[y]es", ANSI_GREEN, True),
            (" / ", TEXT_DIM, False),
            ("[N]o", ANSI_RED, True),
            (" / ", TEXT_DIM, False),
            ("[d]iff", ANSI_CYAN, True),
            (": ", TEXT_MAIN, False),
        ]
        if t >= 6.65:
            p1.append(("d", WHITE, True))
        ex = draw_spans(d, cx, y, p1, alpha=ca)
        if 5.55 <= t < 6.75:
            draw_cursor(d, ex, y, t, alpha=ca)
        y += lh + 10

    if t >= 6.80:
        diff_lines = [
            (6.80, [("--- a/config.toml", TEXT_MUTED, True)], None),
            (6.84, [("+++ b/config.toml", TEXT_MUTED, True)], None),
            (6.88, [("@@ -1,4 +1,4 @@", ANSI_CYAN, False)], None),
            (6.92, [(" [service]", TEXT_MAIN, False)], None),
            (6.96, [('-api_url = "https://staging.internal/v2"', ANSI_RED, False)], DIFF_DEL_BG),
            (7.00, [('+api_url = "https://prod.internal/v2"', ANSI_GREEN, False)], DIFF_ADD_BG),
            (7.04, [(" timeout_secs = 15", TEXT_MAIN, False)], None),
        ]
        for ts, sp, rbg in diff_lines:
            if t >= ts:
                draw_spans(d, cx, y, sp, alpha=ca, row_bg=rbg, row_w=row_w)
                y += lh

    if t >= 7.35:
        y += 10
        p2 = [
            ("Apply these changes to real filesystem? ", TEXT_MAIN, False),
            ("[y]es", ANSI_GREEN, True),
            (" / ", TEXT_DIM, False),
            ("[N]o", ANSI_RED, True),
            (" / ", TEXT_DIM, False),
            ("[d]iff", ANSI_CYAN, True),
            (": ", TEXT_MAIN, False),
        ]
        if t >= 9.35:
            p2.append(("y", WHITE, True))
        ex = draw_spans(d, cx, y, p2, alpha=ca)
        if 7.35 <= t < 9.45:
            draw_cursor(d, ex, y, t, alpha=ca)
        y += lh + 10

    if t >= 9.55:
        draw_spans(
            d,
            cx,
            y,
            [
                ("Applied 3 change(s). ", ANSI_GREEN, True),
                ("Archived 4.2 KiB pre-images (revert anytime with: ", TEXT_MAIN, False),
                ("undo", ANSI_CYAN, True),
                (")", TEXT_MAIN, False),
            ],
            alpha=ca,
        )

    return img


def render_undo(t: float) -> Image.Image:
    """12.2s -> 19.2s: `undo` and `redo` rollback."""
    img = Image.new("RGB", (W, H), CANVAS_BG)
    d = ImageDraw.Draw(img)

    a_in = smoothstep((t - 12.2) / 0.25)
    a_out = 1.0 - smoothstep((t - 18.85) / 0.35)
    ca = a_in * a_out

    draw_section_tabs(d, 1, alpha=1.0)
    cx, cy = draw_terminal_window(d, "~/workspace", "mement0")

    lh = 47
    y = cy

    # 1. `ls cache/`
    c1, _ = typed_text("ls cache/", t, 12.40, cps=28.0)
    ex = draw_spans(d, cx, y, [("$ ", ANSI_GREEN, True), (c1, WHITE, False)], alpha=ca)
    if t < 12.85:
        draw_cursor(d, ex, y, t, alpha=ca)
    y += lh

    if t >= 12.90:
        draw_spans(d, cx, y, [("ls: cannot access 'cache/': No such file or directory", ANSI_RED, False)], alpha=ca)
        y += lh + 18

    # 2. `undo`
    if t >= 13.45:
        c2, _ = typed_text("undo", t, 13.45, cps=20.0)
        ex = draw_spans(d, cx, y, [("$ ", ANSI_GREEN, True), (c2, ANSI_YELLOW, True)], alpha=ca)
        if 13.45 <= t < 13.85:
            draw_cursor(d, ex, y, t, alpha=ca)
        y += lh

    if t >= 13.90:
        undo_lines = [
            (
                13.90,
                [
                    ("Undo ", ANSI_YELLOW, True),
                    ("(sed -i 's/staging/prod/g' config.toml && rm -rf cache/):", TEXT_MUTED, False),
                ],
            ),
            (13.98, [("  * recreate deleted dir /home/user/workspace/cache", TEXT_MAIN, False)]),
            (14.04, [("  * restore deleted file /home/user/workspace/cache/session.tmp", TEXT_MAIN, False)]),
            (14.10, [("  * restore modified file /home/user/workspace/config.toml", TEXT_MAIN, False)]),
        ]
        for ts, sp in undo_lines:
            if t >= ts:
                draw_spans(d, cx, y, sp, alpha=ca)
                y += lh
        y += 18

    # 3. `grep api_url config.toml`
    if t >= 14.90:
        c3, _ = typed_text("grep api_url config.toml", t, 14.90, cps=32.0)
        ex = draw_spans(d, cx, y, [("$ ", ANSI_GREEN, True), (c3, WHITE, False)], alpha=ca)
        if 14.90 <= t < 15.80:
            draw_cursor(d, ex, y, t, alpha=ca)
        y += lh

    if t >= 15.85:
        draw_spans(
            d,
            cx,
            y,
            [
                ('api_url = "https://', TEXT_MAIN, False),
                ("staging", ANSI_GREEN, True),
                ('.internal/v2"', TEXT_MAIN, False),
            ],
            alpha=ca,
        )
        y += lh + 18

    # 4. `redo`
    if t >= 16.55:
        c4, _ = typed_text("redo", t, 16.55, cps=20.0)
        ex = draw_spans(d, cx, y, [("$ ", ANSI_GREEN, True), (c4, ANSI_CYAN, True)], alpha=ca)
        if 16.55 <= t < 16.95:
            draw_cursor(d, ex, y, t, alpha=ca)
        y += lh

    if t >= 17.00:
        redo_lines = [
            (
                17.00,
                [
                    ("Redo ", ANSI_CYAN, True),
                    ("(sed -i 's/staging/prod/g' config.toml && rm -rf cache/):", TEXT_MUTED, False),
                ],
            ),
            (17.06, [("  * re-apply file /home/user/workspace/config.toml", TEXT_MAIN, False)]),
            (17.12, [("  * re-delete /home/user/workspace/cache/session.tmp", TEXT_MAIN, False)]),
            (17.18, [("  * re-remove dir /home/user/workspace/cache", TEXT_MAIN, False)]),
        ]
        for ts, sp in redo_lines:
            if t >= ts:
                draw_spans(d, cx, y, sp, alpha=ca)
                y += lh

    return img


def draw_tui_box(
    d: ImageDraw.ImageDraw,
    box: Tuple[int, int, int, int],
    title: str,
    border_col: Tuple[int, int, int],
    title_col: Tuple[int, int, int],
    alpha: float,
) -> None:
    x1, y1, x2, y2 = box
    d.rectangle(
        [x1, y1, x2, y2],
        fill=TERM_BG,
        outline=fade_on_bg(border_col, TERM_BG, alpha),
        width=2,
    )
    if title:
        f = _CACHE["fonts"]["tui_bold"]
        tw, th = text_size(f, title)
        tx = x1 + 18
        ty = y1 - th // 2 - 4
        d.rectangle([tx - 6, y1 - 8, tx + tw + 6, y1 + 8], fill=TERM_BG)
        d.text((tx, ty), title, font=f, fill=fade_on_bg(title_col, TERM_BG, alpha))


def render_recall(t: float) -> Image.Image:
    """19.2s -> 27.2s: Authentic `ratatui` `recall` TUI."""
    img = Image.new("RGB", (W, H), CANVAS_BG)
    d = ImageDraw.Draw(img)

    a_out = 1.0 - smoothstep((t - 26.80) / 0.40)

    draw_section_tabs(d, 2, alpha=a_out)
    cx, cy = draw_terminal_window(d, "~/workspace", "mement0 recall")

    # Launch `recall` from shell during 19.2 -> 19.9
    if t < 19.95:
        c_rec, _ = typed_text("recall", t, 19.30, cps=22.0)
        ex = draw_spans(d, cx, cy, [("$ ", ANSI_GREEN, True), (c_rec, WHITE, False)])
        if t < 19.80:
            draw_cursor(d, ex, cy, t)
        return img

    tui_a = smoothstep((t - 19.95) / 0.20) * a_out
    searching = 21.10 <= t < 23.80
    if 21.20 <= t < 24.00:
        q_txt, _ = typed_text("ECONNREFUSED", t, 21.20, cps=18.0)
    else:
        q_txt = ""

    active_tab = 1 if t >= 24.00 else 0

    tx1 = WIN_X + 26
    ty1 = WIN_Y + BAR_H + 22
    tx2 = WIN_X + WIN_W - 26
    ty2 = WIN_Y + WIN_H - 20

    # 1. Search bar
    sb_box = (tx1, ty1, tx2, ty1 + 80)
    s_title = " mement0 recall - SEARCHING (Enter/Esc) " if searching else " mement0 recall - Press / to search "
    draw_tui_box(
        d,
        sb_box,
        s_title,
        BORDER_ACTIVE if searching else BORDER,
        ANSI_CYAN if searching else TEXT_MAIN,
        tui_a,
    )

    hits = 1 if len(q_txt) >= 3 else 5
    f_tui = _CACHE["fonts"]["tui"]
    f_tui_b = _CACHE["fonts"]["tui_bold"]
    f_sm = _CACHE["fonts"]["tui_sm"]

    cursor_ch = "_" if (searching and int(t * 2.5) % 2 == 0) else ""
    draw_spans(
        d,
        tx1 + 22,
        ty1 + 26,
        [
            ("> ", ANSI_CYAN, True),
            (q_txt, WHITE, True),
            (cursor_ch, WHITE, True),
            (f"   ({hits} hits)", TEXT_MUTED, False),
        ],
        alpha=tui_a,
        font_reg_key="tui",
        font_bold_key="tui_bold",
    )

    # 2. Split body
    body_top = ty1 + 98
    body_bot = ty2 - 76
    split_x = tx1 + int((tx2 - tx1) * 0.44)

    left_box = (tx1, body_top, split_x - 10, body_bot)
    draw_tui_box(d, left_box, " Unified Timeline ", BORDER, TEXT_MAIN, tui_a)

    all_rows = [
        ("✓", ANSI_GREEN, "  12s ago", "whatif \"sed -i 's/staging/prod/g' config.toml\"", " [Δ 3]", ANSI_YELLOW),
        ("✗", ANSI_RED, "   4m ago", "curl -sS http://127.0.0.1:8080/health", "", ANSI_YELLOW),
        ("✓", ANSI_GREEN, "  18m ago", "cargo test --workspace", "", ANSI_YELLOW),
        ("✓", ANSI_GREEN, "  41m ago", "m0trace rm -rf old_exports/", " [reverted 7]", ANSI_MAGENTA),
        ("✓", ANSI_GREEN, "   2h ago", "docker compose up -d postgres", "", ANSI_YELLOW),
    ]
    rows = [all_rows[1]] if len(q_txt) >= 3 else all_rows

    ry = body_top + 28
    for idx, (badge, bcol, rel, cmd, tag, tcol) in enumerate(rows):
        row_bg = TUI_SEL_BG if idx == 0 else None
        max_cmd_chars = 35 if tag else 42
        cmd_disp = cmd if len(cmd) <= max_cmd_chars else cmd[: max_cmd_chars - 1] + "…"
        draw_spans(
            d,
            tx1 + 20,
            ry,
            [
                (badge + " ", bcol, True),
                (rel + " ", TEXT_MUTED if idx == 0 else TEXT_DIM, False),
                (cmd_disp, WHITE if idx == 0 else TEXT_MAIN, idx == 0),
                (tag, tcol, False),
            ],
            alpha=tui_a,
            font_reg_key="tui",
            font_bold_key="tui_bold",
            row_bg=row_bg,
            row_w=split_x - tx1 - 32,
            row_h=44,
        )
        ry += 56

    # 3. Right pane
    rx1 = split_x + 10
    tab_box = (rx1, body_top, tx2, body_top + 76)
    draw_tui_box(d, tab_box, " Inspector ", BORDER, TEXT_MAIN, tui_a)

    tab_labels = ["1: Output", "2: File Diff", "3: Info"]
    tx = rx1 + 24
    for i, tlab in enumerate(tab_labels):
        is_act = i == active_tab
        d.text(
            (tx, body_top + 23),
            tlab,
            font=f_tui_b if is_act else f_tui,
            fill=fade_on_bg(ANSI_CYAN if is_act else TEXT_MUTED, TERM_BG, tui_a),
        )
        tx += int(f_tui_b.getlength(tlab)) + 34
        if i < 2:
            d.text((tx - 20, body_top + 23), "│", font=f_tui, fill=fade_on_bg(TEXT_DIM, TERM_BG, tui_a))

    detail_box = (rx1, body_top + 90, tx2, body_bot)
    draw_tui_box(d, detail_box, "", BORDER, TEXT_MAIN, tui_a)

    dx = rx1 + 26
    dy = body_top + 114
    dlh = 42
    dw = tx2 - rx1 - 46

    if len(q_txt) >= 3:
        lines_out = [
            ([("Command : ", TEXT_MUTED, False), ("curl -sS http://127.0.0.1:8080/health", WHITE, True)], None),
            ([("Exit    : ", TEXT_MUTED, False), ("7", ANSI_RED, True), ("   CWD: /home/user/workspace", TEXT_DIM, False)], None),
            ([("", TEXT_MAIN, False)], None),
            ([("curl: (7) Failed to connect to 127.0.0.1 port 8080 after 1 ms:", TEXT_MAIN, False)], None),
            ([("Could not connect to server: ", ANSI_RED, False), ("ECONNREFUSED", ANSI_YELLOW, True)], DIFF_DEL_BG),
            ([("", TEXT_MAIN, False)], None),
            ([("[stderr] api-server not listening on :8080", TEXT_MUTED, False)], None),
        ]
        for sp, rbg in lines_out:
            draw_spans(d, dx, dy, sp, alpha=tui_a, font_reg_key="tui", font_bold_key="tui_bold", row_bg=rbg, row_w=dw, row_h=38)
            dy += dlh
    elif active_tab == 1:
        lines_diff = [
            ([("Tx 0195a3f1-7c2b-7e90", ANSI_CYAN, True), ("  [committed, whatif_apply, 3 ops]", TEXT_MUTED, False)], None),
            ([("", TEXT_MAIN, False)], None),
            ([("--- modify  /home/user/workspace/config.toml", ANSI_YELLOW, True)], None),
            ([("  [service]", TEXT_MUTED, False)], None),
            ([('  - api_url = "https://staging.internal/v2"', ANSI_RED, False)], DIFF_DEL_BG),
            ([('  + api_url = "https://prod.internal/v2"', ANSI_GREEN, False)], DIFF_ADD_BG),
            ([("    timeout_secs = 15", TEXT_MUTED, False)], None),
            ([("", TEXT_MAIN, False)], None),
            ([("--- delete  /home/user/workspace/cache/session.tmp", ANSI_RED, True), ("  (3.9 KiB in CAS)", TEXT_DIM, False)], None),
            ([("--- rmdir   /home/user/workspace/cache", ANSI_RED, True)], None),
        ]
        for sp, rbg in lines_diff:
            draw_spans(d, dx, dy, sp, alpha=tui_a, font_reg_key="tui", font_bold_key="tui_bold", row_bg=rbg, row_w=dw, row_h=38)
            dy += dlh
    else:
        lines_def = [
            ([("[mement0 whatif]", WHITE, True), (" backend=kernel-overlayfs exit=0", TEXT_MUTED, False)], None),
            ([("Summary (/home/user/workspace): +0 created, ~1 modified, -2 deleted", TEXT_MAIN, False)], None),
            ([("  ~  modified     config.toml (148 B -> 145 B)", ANSI_YELLOW, False)], None),
            ([("  -  deleted      cache/session.tmp", ANSI_RED, False)], None),
            ([("  -  rmdir        cache", ANSI_RED, False)], None),
            ([("", TEXT_MAIN, False)], None),
            ([("Applied 3 change(s). Archived 4.2 KiB pre-images", ANSI_GREEN, True)], None),
            ([("Linked Tx: 0195a3f1-7c2b-7e90", ANSI_CYAN, False)], None),
        ]
        for sp, rbg in lines_def:
            draw_spans(d, dx, dy, sp, alpha=tui_a, font_reg_key="tui", font_bold_key="tui_bold", row_bg=rbg, row_w=dw, row_h=38)
            dy += dlh

    # 4. Footer
    fy = body_bot + 14
    status_msg = (
        "Type to search full terminal output (Enter/Esc to finish)"
        if searching
        else ("Viewing linked file diff. Press [u] to undo transaction." if active_tab == 1 else "5 commands stored in local SQLite FTS5 index")
    )
    d.text((tx1 + 4, fy), status_msg, font=f_sm, fill=fade_on_bg(ANSI_YELLOW, TERM_BG, tui_a))
    hints = "[/] Search  [j/k] Select  [J/K] Scroll  [Tab] Pane  [y] Copy  [u] Undo  [r] Redo  [f] Failed  [c] Changes  [q] Quit"
    d.text((tx1 + 4, fy + 30), hints, font=f_sm, fill=fade_on_bg(TEXT_DIM, TERM_BG, tui_a))

    return img


def render_outro(t: float) -> Image.Image:
    """27.2s -> 30.0s: Clean, plain outro."""
    img = Image.new("RGB", (W, H), CANVAS_BG)
    d = ImageDraw.Draw(img)

    a_in = smoothstep((t - 27.2) / 0.35)
    a_out = 1.0 - smoothstep((t - 29.6) / 0.40)
    a = a_in * a_out

    draw_centered_text(d, W // 2, 505, "mement0", _CACHE["fonts"]["title_sm"], fade_on_bg(WHITE, CANVAS_BG, a))

    # Plain install command box
    bw, bh = 820, 96
    bx1 = (W - bw) // 2
    by1 = 620
    d.rounded_rectangle(
        [bx1, by1, bx1 + bw, by1 + bh],
        radius=8,
        fill=fade_on_bg(TERM_BG, CANVAS_BG, a),
        outline=fade_on_bg(BORDER, CANVAS_BG, a),
        width=2,
    )
    f_cta = _CACHE["fonts"]["cta"]
    cmd_txt = "$ cargo install mement0"
    cw, ch = text_size(f_cta, cmd_txt)
    cb = f_cta.getbbox(cmd_txt)
    tx = (W - cw) // 2
    ty = by1 + (bh - ch) // 2 - cb[1]
    d.text((tx, ty), "$ ", font=f_cta, fill=fade_on_bg(ANSI_GREEN, TERM_BG, a))
    d.text((tx + int(f_cta.getlength("$ ")), ty), "cargo install mement0", font=f_cta, fill=fade_on_bg(WHITE, TERM_BG, a))

    draw_centered_text(
        d,
        W // 2,
        782,
        "github.com/DevMohanbagri/mement0",
        _CACHE["fonts"]["sub_mono"],
        fade_on_bg(ANSI_CYAN, CANVAS_BG, a),
    )

    draw_centered_text(
        d,
        W // 2,
        854,
        "Linux 5.5+  ·  Static x86_64 and aarch64 binaries  ·  Rust  ·  AGPL-3.0",
        _CACHE["fonts"]["foot"],
        fade_on_bg(TEXT_MUTED, CANVAS_BG, a),
    )

    return img


def render_frame_image(frame_idx: int) -> Image.Image:
    t = frame_idx / FPS
    if t < 2.8:
        return render_intro(t)
    if t < 12.2:
        return render_whatif(t)
    if t < 19.2:
        return render_undo(t)
    if t < 27.2:
        return render_recall(t)
    return render_outro(t)


def render_frame_bytes(frame_idx: int) -> bytes:
    return render_frame_image(frame_idx).tobytes()


def render_gif_frame_bytes(frame_idx: int) -> bytes:
    return render_frame_image(frame_idx).resize((1280, 720), Image.Resampling.LANCZOS).tobytes()


def main() -> None:
    OUT_MP4.parent.mkdir(parents=True, exist_ok=True)
    keyframes_dir = Path(os.environ.get("MEMENT0_KEYFRAMES_DIR", "")) if os.environ.get("MEMENT0_KEYFRAMES_DIR") else None

    if keyframes_dir:
        keyframes_dir.mkdir(parents=True, exist_ok=True)
        init_worker()
        shots = [
            ("01_intro.png", int(1.5 * FPS)),
            ("02_whatif_diff.png", int(8.2 * FPS)),
            ("03_whatif_applied.png", int(10.6 * FPS)),
            ("04_undo_redo.png", int(18.0 * FPS)),
            ("05_recall_search.png", int(22.8 * FPS)),
            ("06_recall_diff.png", int(25.4 * FPS)),
            ("07_outro.png", int(28.5 * FPS)),
        ]
        for fname, fidx in shots:
            render_frame_image(fidx).save(keyframes_dir / fname)
        print(f"Saved {len(shots)} clean 1440p keyframes to {keyframes_dir}")
        if "--keyframes-only" in sys.argv:
            return

    tmp_mp4 = OUT_MP4.with_name("demo.tmp.mp4")
    tmp_gif = OUT_GIF.with_name("demo.tmp.gif")

    print(f"Rendering {TOTAL_FRAMES} frames ({W}x{H} @ {FPS}fps) -> {OUT_MP4}")
    ffmpeg_cmd = [
        "ffmpeg",
        "-y",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "rgb24",
        "-s",
        f"{W}x{H}",
        "-r",
        str(FPS),
        "-i",
        "-",
        "-c:v",
        "libx264",
        "-preset",
        "slow",
        "-crf",
        "14",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        str(tmp_mp4),
    ]
    proc = subprocess.Popen(ffmpeg_cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None

    workers = min(8, os.cpu_count() or 4)
    with mp.Pool(processes=workers, initializer=init_worker) as pool:
        for idx, raw in enumerate(pool.imap(render_frame_bytes, range(TOTAL_FRAMES), chunksize=12)):
            proc.stdin.write(raw)
            if (idx + 1) % 300 == 0 or idx + 1 == TOTAL_FRAMES:
                print(f"  MP4 encoded {idx + 1}/{TOTAL_FRAMES} frames", flush=True)

    proc.stdin.close()
    err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    if proc.wait() != 0:
        if tmp_mp4.exists():
            tmp_mp4.unlink()
        raise RuntimeError(f"ffmpeg MP4 encoding failed:\n{err}")
    tmp_mp4.replace(OUT_MP4)

    print(f"Rendering crisp 1280x720 @ 15fps RGB stream -> {OUT_GIF}")
    gif_indices = list(range(0, TOTAL_FRAMES, 4))
    raw_gif_tmp = OUT_GIF.with_suffix(".rgb.mkv")
    palette_path = OUT_GIF.with_suffix(".palette.png")
    try:
        p_lossless = subprocess.Popen(
            [
                "ffmpeg",
                "-y",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "rgb24",
                "-s",
                "1280x720",
                "-r",
                "15",
                "-i",
                "-",
                "-c:v",
                "libx264rgb",
                "-crf",
                "0",
                "-preset",
                "ultrafast",
                str(raw_gif_tmp),
            ],
            stdin=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert p_lossless.stdin is not None
        with mp.Pool(processes=workers, initializer=init_worker) as pool:
            for raw in pool.imap(render_gif_frame_bytes, gif_indices, chunksize=8):
                p_lossless.stdin.write(raw)
        p_lossless.stdin.close()
        err_l = p_lossless.stderr.read().decode("utf-8", errors="replace") if p_lossless.stderr else ""
        if p_lossless.wait() != 0:
            raise RuntimeError(f"lossless RGB intermediate failed:\n{err_l}")

        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(raw_gif_tmp),
                "-vf",
                "palettegen=max_colors=256:stats_mode=diff",
                str(palette_path),
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-i",
                str(raw_gif_tmp),
                "-i",
                str(palette_path),
                "-lavfi",
                "[0:v][1:v]paletteuse=dither=none:diff_mode=rectangle",
                str(tmp_gif),
            ],
            check=True,
            capture_output=True,
        )
        tmp_gif.replace(OUT_GIF)
    finally:
        for tmp in (raw_gif_tmp, palette_path, tmp_gif):
            if tmp.exists():
                tmp.unlink()

    mp4_mb = OUT_MP4.stat().st_size / (1024 * 1024)
    gif_mb = OUT_GIF.stat().st_size / (1024 * 1024)
    print(f"Done! {OUT_MP4.name}: {mp4_mb:.2f} MiB | {OUT_GIF.name}: {gif_mb:.2f} MiB")


if __name__ == "__main__":
    main()
