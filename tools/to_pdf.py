r"""
Generate docs/USER_MANUAL.pdf from the canonical docs/USER_MANUAL.md.

Produces a publication-grade technical manual with:
- Embedded TrueType typography (Segoe UI + Consolas, with Helvetica/Courier fallback)
- Title banner, auto-numbered Table of Contents, and PDF outline bookmarks
- Running section headers and "Page X of Y" footers
- Proper Markdown parsing (inline code, bold/italic across code, escaped pipes,
  H1-H4 headings, bulleted & numbered lists, indented fenced code blocks)
- Wrapped, proportionally-sized tables with repeating headers and subtle styling
- Tinted, left-accented code blocks that preserve indentation and wrap cleanly
- Orphan-heading prevention (keepWithNext & KeepTogether)
"""

import os
import re
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

MD_PATH = str(Path(__file__).resolve().parent.parent / "docs" / "USER_MANUAL.md")
PDF_PATH = str(Path(__file__).resolve().parent.parent / "docs" / "USER_MANUAL.pdf")

PAGE_W, PAGE_H = letter
MARGIN_X = 48
MARGIN_TOP = 56
MARGIN_BOT = 52
BODY_W = PAGE_W - 2 * MARGIN_X

# ---------------------------------------------------------------------------
# Color Palette (Refined Navy & Slate)
# ---------------------------------------------------------------------------
C_NAVY = colors.HexColor("#0F2D4A")
C_ACCENT = colors.HexColor("#1D5B8C")
C_STEEL = colors.HexColor("#2B6A94")
C_TEXT = colors.HexColor("#1F2933")
C_MUTED = colors.HexColor("#52606D")
C_LIGHT_RULE = colors.HexColor("#CBD5E1")
C_SUBTLE_RULE = colors.HexColor("#E2E8F0")
C_ZEBRA = colors.HexColor("#F8FAFC")
C_CODE_BG = colors.HexColor("#F4F7FA")
C_CODE_BORDER = colors.HexColor("#D5E0EB")
C_INLINE_BG = "#EDF2F7"
C_INLINE_FG = "#0B3D60"
C_NOTE_BG = colors.HexColor("#EDF5FC")
C_TOC_BG = colors.HexColor("#F7FAFC")

# ---------------------------------------------------------------------------
# Font Registration (Segoe UI + Consolas on Windows, fallback otherwise)
# ---------------------------------------------------------------------------
def register_fonts():
    win_fonts = r"C:\Windows\Fonts"
    sans_files = {
        "Sans": "segoeui.ttf",
        "Sans-Bold": "segoeuib.ttf",
        "Sans-Italic": "segoeuii.ttf",
        "Sans-BoldItalic": "segoeuiz.ttf",
    }
    mono_files = {
        "Mono": "consola.ttf",
        "Mono-Bold": "consolab.ttf",
        "Mono-Italic": "consolai.ttf",
        "Mono-BoldItalic": "consolaz.ttf",
    }

    sans_ok = all(os.path.exists(os.path.join(win_fonts, f)) for f in sans_files.values())
    mono_ok = all(os.path.exists(os.path.join(win_fonts, f)) for f in mono_files.values())

    if sans_ok:
        for name, fname in sans_files.items():
            pdfmetrics.registerFont(TTFont(name, os.path.join(win_fonts, fname)))
        pdfmetrics.registerFontFamily(
            "Sans",
            normal="Sans",
            bold="Sans-Bold",
            italic="Sans-Italic",
            boldItalic="Sans-BoldItalic",
        )
        sans_family = ("Sans", "Sans-Bold", "Sans-Italic", "Sans-BoldItalic")
    else:
        sans_family = ("Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Helvetica-BoldOblique")

    if mono_ok:
        for name, fname in mono_files.items():
            pdfmetrics.registerFont(TTFont(name, os.path.join(win_fonts, fname)))
        pdfmetrics.registerFontFamily(
            "Mono",
            normal="Mono",
            bold="Mono-Bold",
            italic="Mono-Italic",
            boldItalic="Mono-BoldItalic",
        )
        mono_family = ("Mono", "Mono-Bold")
    else:
        mono_family = ("Courier", "Courier-Bold")

    return sans_family, mono_family


(F_REG, F_BOLD, F_ITAL, F_BI), (F_MONO, F_MONO_B) = register_fonts()

# ---------------------------------------------------------------------------
# Paragraph Styles
# ---------------------------------------------------------------------------
STYLES = {
    "banner_title": ParagraphStyle(
        "banner_title",
        fontName=F_BOLD,
        fontSize=20,
        leading=25,
        textColor=colors.white,
        spaceAfter=3,
    ),
    "banner_sub": ParagraphStyle(
        "banner_sub",
        fontName=F_REG,
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#CBDCEB"),
    ),
    "toc_title": ParagraphStyle(
        "toc_title",
        fontName=F_BOLD,
        fontSize=10.5,
        leading=14,
        textColor=C_NAVY,
        spaceBefore=4,
        spaceAfter=4,
        keepWithNext=True,
    ),
    "toc_h2": ParagraphStyle(
        "toc_h2",
        fontName=F_REG,
        fontSize=8.3,
        leading=10.8,
        leftIndent=2,
        firstLineIndent=0,
        textColor=C_TEXT,
        spaceBefore=0,
        spaceAfter=0,
    ),
    "h2": ParagraphStyle(
        "h2",
        fontName=F_BOLD,
        fontSize=13.5,
        leading=17.5,
        textColor=C_NAVY,
        spaceBefore=14,
        spaceAfter=7,
        keepWithNext=True,
    ),
    "h3": ParagraphStyle(
        "h3",
        fontName=F_BOLD,
        fontSize=10.8,
        leading=14.2,
        textColor=C_ACCENT,
        spaceBefore=12,
        spaceAfter=4,
        keepWithNext=True,
    ),
    "h4": ParagraphStyle(
        "h4",
        fontName=F_BOLD,
        fontSize=9.5,
        leading=12.8,
        textColor=C_STEEL,
        spaceBefore=9,
        spaceAfter=3,
        keepWithNext=True,
    ),
    "body": ParagraphStyle(
        "body",
        fontName=F_REG,
        fontSize=8.9,
        leading=12.8,
        textColor=C_TEXT,
        alignment=TA_LEFT,
        spaceAfter=5.5,
    ),
    "bullet": ParagraphStyle(
        "bullet",
        fontName=F_REG,
        fontSize=8.8,
        leading=12.6,
        textColor=C_TEXT,
        leftIndent=16,
        bulletIndent=6,
        spaceAfter=3,
    ),
    "numlist": ParagraphStyle(
        "numlist",
        fontName=F_REG,
        fontSize=8.8,
        leading=12.6,
        textColor=C_TEXT,
        leftIndent=18,
        bulletIndent=4,
        spaceAfter=3.5,
    ),
    "code": ParagraphStyle(
        "code",
        fontName=F_MONO,
        fontSize=7.6,
        leading=10.4,
        textColor=colors.HexColor("#1A202C"),
        wordWrap="LTR",
    ),
    "tbl_hdr": ParagraphStyle(
        "tbl_hdr",
        fontName=F_BOLD,
        fontSize=8.2,
        leading=10.8,
        textColor=colors.white,
    ),
    "tbl_cell": ParagraphStyle(
        "tbl_cell",
        fontName=F_REG,
        fontSize=8.1,
        leading=11.4,
        textColor=C_TEXT,
    ),
    "tbl_flag": ParagraphStyle(
        "tbl_flag",
        fontName=F_REG,
        fontSize=8.0,
        leading=11.2,
        textColor=C_NAVY,
    ),
    "tbl_note": ParagraphStyle(
        "tbl_note",
        fontName=F_ITAL,
        fontSize=8.1,
        leading=11.2,
        textColor=C_MUTED,
    ),
    "footer_note": ParagraphStyle(
        "footer_note",
        fontName=F_ITAL,
        fontSize=8.2,
        leading=11.6,
        textColor=C_MUTED,
        spaceBefore=4,
        spaceAfter=4,
    ),
}


# ---------------------------------------------------------------------------
# Inline Markdown -> ReportLab Paragraph XML
# ---------------------------------------------------------------------------
def inline_md(text, code_size=8.0, code_bg=True):
    """Convert inline Markdown (`code`, **bold**, *italic*, [link](url)) to ReportLab XML.

    Tokenizes inline code spans first so bold/italic markers that wrap code spans
    (e.g. `**`--image` reduced feature set**` or `*Keep ... `src/main.cpp` ...*`)
    render properly without mis-nesting tags.
    """
    # Unescape markdown escaped pipes
    text = text.replace(r"\|", "|")

    tokens = []

    def _stash_code(match):
        raw_code = xml_escape(match.group(1))
        if code_bg:
            html = (
                f'<font name="{F_MONO}" size="{code_size}" '
                f'color="{C_INLINE_FG}" backColor="{C_INLINE_BG}">'
                f"{raw_code}</font>"
            )
        else:
            html = f'<font name="{F_MONO}" size="{code_size}" color="{C_INLINE_FG}">{raw_code}</font>'
        idx = len(tokens)
        tokens.append(html)
        return f"\x00CODE{idx}\x00"

    # 1. Extract inline code spans before escaping or emphasis parsing
    s = re.sub(r"`([^`]+)`", _stash_code, text)

    # 2. Escape remaining plain text for XML
    s = xml_escape(s)

    # 3. Markdown links [label](url)
    s = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        rf'<a href="\2" color="{C_ACCENT.hexval()}"><u>\1</u></a>',
        s,
    )

    # 4. Bold **...**
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)

    # 5. Italic *...* (avoid matching stray asterisks around spaces or identifiers)
    s = re.sub(r"(?<!\w)\*(?!\s)(.+?)(?<!\s)\*(?!\w)", r"<i>\1</i>", s)

    # 6. Restore stashed inline code spans
    for idx, html in enumerate(tokens):
        s = s.replace(f"\x00CODE{idx}\x00", html)

    return s


def strip_md_plain(text):
    """Strip inline markdown for bookmarks and running headers."""
    text = text.replace(r"\|", "|")
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"\*(.+?)\*", r"\1", text)
    return text.strip()


# ---------------------------------------------------------------------------
# Markdown Table Row Splitter (respects backticks and escaped \|)
# ---------------------------------------------------------------------------
def split_table_row(line):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith(r"\|"):
        s = s[:-1]

    cells = []
    buf = []
    in_code = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n and s[i + 1] == "|":
            buf.append("|")
            i += 2
            continue
        if ch == "`":
            in_code = not in_code
            buf.append(ch)
            i += 1
            continue
        if ch == "|" and not in_code:
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def is_separator_row(cells):
    return len(cells) > 0 and all(re.fullmatch(r":?-{2,}:?", c.strip()) for c in cells)


# ---------------------------------------------------------------------------
# Code Block Builder
# ---------------------------------------------------------------------------
def make_code_block(lines, indent_left=0):
    """Build a styled, tinted code block with left accent border and preserved indentation."""
    # Strip common trailing empty lines
    while lines and lines[-1].strip() == "":
        lines = lines[:-1]
    while lines and lines[0].strip() == "":
        lines = lines[1:]
    if not lines:
        return Spacer(1, 0)

    # Dedent common leading whitespace if block was indented (e.g. inside a bullet)
    non_empty = [ln for ln in lines if ln.strip()]
    min_indent = min((len(ln) - len(ln.lstrip(" ")) for ln in non_empty), default=0)
    dedented = [ln[min_indent:] if len(ln) >= min_indent else ln for ln in lines]

    max_len = max((len(ln) for ln in dedented), default=0)
    avail_w = BODY_W - indent_left
    # Use slightly smaller monospace font if lines are very long (e.g. JSON-RPC examples)
    font_size = 7.1 if max_len > 92 else 7.7
    leading = 9.8 if max_len > 92 else 10.6

    code_style = ParagraphStyle(
        "code_dyn",
        parent=STYLES["code"],
        fontSize=font_size,
        leading=leading,
        wordWrap="CJK" if max_len > 95 else "LTR",
    )

    formatted_lines = []
    for ln in dedented:
        ln_exp = ln.replace("\t", "    ")
        esc = xml_escape(ln_exp)
        # Preserve leading spaces and consecutive spaces
        m = re.match(r"^( +)", esc)
        if m:
            esc = ("&nbsp;" * len(m.group(1))) + esc[len(m.group(1)):]
        esc = esc.replace("  ", "&nbsp;&nbsp;")
        formatted_lines.append(esc if esc else "&nbsp;")

    # Build table rows (single cell if short so it stays together; per-line if long)
    if len(formatted_lines) <= 22:
        p = Paragraph("<br/>".join(formatted_lines), code_style)
        rows = [[p]]
        t = Table(rows, colWidths=[avail_w])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), C_CODE_BG),
                    ("BOX", (0, 0), (-1, -1), 0.6, C_CODE_BORDER),
                    ("LINEBEFORE", (0, 0), (0, -1), 2.5, C_ACCENT),
                    ("TOPPADDING", (0, 0), (-1, -1), 6.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6.5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 9),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
    else:
        rows = [[Paragraph(ln, code_style)] for ln in formatted_lines]
        t = Table(rows, colWidths=[avail_w], splitByRow=1)
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), C_CODE_BG),
                    ("BOX", (0, 0), (-1, -1), 0.6, C_CODE_BORDER),
                    ("LINEBEFORE", (0, 0), (0, -1), 2.5, C_ACCENT),
                    ("TOPPADDING", (0, 0), (-1, -1), 1),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                    ("TOPPADDING", (0, 0), (-1, 0), 6),
                    ("BOTTOMPADDING", (0, -1), (-1, -1), 6),
                    ("LEFTPADDING", (0, 0), (-1, -1), 9),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )

    if indent_left > 0:
        t.hAlign = "RIGHT"
    return t


# ---------------------------------------------------------------------------
# Smart Table Builder
# ---------------------------------------------------------------------------
def compute_col_widths(headers, body_rows):
    ncol = len(headers)
    h_lower = [h.lower().strip() for h in headers]

    if ncol == 2:
        h0 = h_lower[0]
        if h0 == "component":
            return [BODY_W * 0.27, BODY_W * 0.73]
        if h0 == "dock":
            return [BODY_W * 0.24, BODY_W * 0.76]
        if h0 == "backend":
            return [BODY_W * 0.21, BODY_W * 0.79]
        if h0 == "symptom":
            return [BODY_W * 0.36, BODY_W * 0.64]
        if h0 == "flag":
            # Measure longest flag cell text
            max_flag = max((len(strip_md_plain(r[0])) for r in body_rows if len(r) >= 2), default=16)
            if max_flag >= 34:
                frac = 0.35
            elif max_flag >= 24:
                frac = 0.31
            else:
                frac = 0.26
            return [BODY_W * frac, BODY_W * (1.0 - frac)]
        return [BODY_W * 0.30, BODY_W * 0.70]

    if ncol == 3:
        if h_lower == ["kind", "syntax", "meaning"]:
            return [BODY_W * 0.12, BODY_W * 0.27, BODY_W * 0.61]
        if h_lower == ["flag", "default", "meaning"]:
            return [BODY_W * 0.25, BODY_W * 0.14, BODY_W * 0.61]
        return [BODY_W / 3.0] * 3

    return [BODY_W / ncol] * ncol


def make_table(raw_rows):
    if not raw_rows:
        return Spacer(1, 0)

    headers = raw_rows[0]
    ncol = len(headers)
    body_rows = raw_rows[1:]
    col_widths = compute_col_widths(headers, body_rows)

    data = []
    # Header row
    data.append([Paragraph(inline_md(h, code_size=7.8, code_bg=False), STYLES["tbl_hdr"]) for h in headers])

    extra_cmds = []
    for row_idx, r in enumerate(body_rows, start=1):
        # Handle single-cell note row inside a multi-column table (e.g. §3.8)
        if len(r) == 1 and ncol > 1:
            p = Paragraph(inline_md(r[0], code_size=7.6), STYLES["tbl_note"])
            data.append([p] + [""] * (ncol - 1))
            extra_cmds.append(("SPAN", (0, row_idx), (ncol - 1, row_idx)))
            extra_cmds.append(("BACKGROUND", (0, row_idx), (ncol - 1, row_idx), C_NOTE_BG))
            continue

        padded = (r + [""] * ncol)[:ncol]
        p_row = []
        for c_idx, cell in enumerate(padded):
            if c_idx == 0:
                # First column: slightly tighter code without noisy background boxes on pure flag cells
                is_pure_code = bool(re.fullmatch(r"`[^`]+`(\s*/\s*`[^`]+`)*", cell.strip()))
                style = STYLES["tbl_flag"]
                p_row.append(
                    Paragraph(
                        inline_md(cell, code_size=7.7, code_bg=not is_pure_code),
                        style,
                    )
                )
            else:
                p_row.append(Paragraph(inline_md(cell, code_size=7.6, code_bg=True), STYLES["tbl_cell"]))
        data.append(p_row)

    t = Table(data, colWidths=col_widths, repeatRows=1, splitByRow=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), C_NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("TOPPADDING", (0, 1), (-1, -1), 4.5),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 4.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6.5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6.5),
        ("LINEBELOW", (0, 0), (-1, 0), 1.0, C_NAVY),
        ("LINEBELOW", (0, 1), (-1, -2), 0.4, C_LIGHT_RULE),
        ("LINEBELOW", (0, -1), (-1, -1), 0.8, C_NAVY),
        ("LINEBEFORE", (1, 1), (-1, -1), 0.35, C_SUBTLE_RULE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, C_ZEBRA]),
    ]
    cmds.extend(extra_cmds)
    t.setStyle(TableStyle(cmds))
    return t


# ---------------------------------------------------------------------------
# Custom Heading Flowables (for TOC + PDF Bookmarks + Running Header)
# ---------------------------------------------------------------------------
class SectionHeading(Paragraph):
    def __init__(self, text, style, level, plain_title, bookmark_key, draw_rule=False):
        super().__init__(text, style)
        self.toc_level = level
        self.plain_title = plain_title
        self.bookmark_key = bookmark_key
        self.draw_rule = draw_rule

    def draw(self):
        super().draw()
        if self.draw_rule:
            self.canv.saveState()
            self.canv.setStrokeColor(C_ACCENT)
            self.canv.setLineWidth(1.0)
            self.canv.line(0, -3.5, self.width, -3.5)
            self.canv.restoreState()


# ---------------------------------------------------------------------------
# Numbered Canvas ("Page X of Y" + Running Header)
# ---------------------------------------------------------------------------
class ManualCanvas(pdfcanvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total_pages)
            super().showPage()
        super().save()

    def _draw_chrome(self, total_pages):
        page_num = self._pageNumber
        section = getattr(self, "_current_section", "")
        self.saveState()

        # Running Header (pages 2+)
        if page_num > 1:
            hdr_y = PAGE_H - 34
            self.setStrokeColor(C_LIGHT_RULE)
            self.setLineWidth(0.5)
            self.line(MARGIN_X, hdr_y - 5, PAGE_W - MARGIN_X, hdr_y - 5)

            self.setFont(F_BOLD, 7.5)
            self.setFillColor(C_NAVY)
            self.drawString(MARGIN_X, hdr_y, "riscv-decomp User Manual")

            if section:
                self.setFont(F_REG, 7.5)
                self.setFillColor(C_MUTED)
                self.drawRightString(PAGE_W - MARGIN_X, hdr_y, section)

        # Running Footer (all pages)
        ftr_y = 28
        self.setStrokeColor(C_LIGHT_RULE)
        self.setLineWidth(0.5)
        self.line(MARGIN_X, ftr_y + 11, PAGE_W - MARGIN_X, ftr_y + 11)

        self.setFont(F_REG, 7.5)
        self.setFillColor(C_MUTED)
        self.drawString(MARGIN_X, ftr_y, "riscv-decomp — C++20 Multi-Architecture Decompiler")
        self.drawRightString(PAGE_W - MARGIN_X, ftr_y, f"Page {page_num} of {total_pages}")

        self.restoreState()


# ---------------------------------------------------------------------------
# Document Template with TOC + Bookmarks + Section Tracking
# ---------------------------------------------------------------------------
class ManualDocTemplate(BaseDocTemplate):
    def __init__(self, filename, **kwargs):
        super().__init__(filename, **kwargs)
        self.current_section = ""
        self._seen_bookmarks = set()
        self._flowables_on_page = 0

    def handle_documentBegin(self):
        super().handle_documentBegin()
        self.current_section = ""
        self._seen_bookmarks = set()

    def handle_pageBegin(self):
        super().handle_pageBegin()
        self._flowables_on_page = 0
        self.canv._current_section = self.current_section

    def afterFlowable(self, flowable):
        self._flowables_on_page += 1
        if isinstance(flowable, SectionHeading):
            key = flowable.bookmark_key
            plain = flowable.plain_title
            level = flowable.toc_level

            if level == 0:
                self.current_section = plain
                # If this H2 is at the top of the page (first flowable), show it in this page's header
                if self._flowables_on_page <= 2 or not getattr(self.canv, "_current_section", ""):
                    self.canv._current_section = plain

            # Register bookmark destination + PDF outline entry
            self.canv.bookmarkPage(key)
            if key not in self._seen_bookmarks:
                self._seen_bookmarks.add(key)
                self.canv.addOutlineEntry(plain, key, level=level, closed=False)

            # Notify TOC for H2 headings (level 0)
            if level == 0:
                self.notify("TOCEntry", (0, plain, self.page, key))


# ---------------------------------------------------------------------------
# Title Banner & TOC Box
# ---------------------------------------------------------------------------
def make_title_banner(title_text):
    inner = [
        Paragraph(xml_escape(title_text), STYLES["banner_title"]),
        Paragraph(
            "Self-Contained C++20 Multi-Architecture Decompiler, Emulation, GUI &amp; Collaboration Suite",
            STYLES["banner_sub"],
        ),
    ]
    t = Table([[inner]], colWidths=[BODY_W])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), C_NAVY),
                ("LINEBEFORE", (0, 0), (0, -1), 4.5, colors.HexColor("#4DA3E0")),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 11),
                ("LEFTPADDING", (0, 0), (-1, -1), 16),
                ("RIGHTPADDING", (0, 0), (-1, -1), 16),
            ]
        )
    )
    return t


def make_toc_flowables():
    toc = TableOfContents()
    toc.dotsMinLevel = 0
    toc.levelStyles = [STYLES["toc_h2"]]
    toc.tableStyle = TableStyle(
        [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 1.0),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1.0),
            ("BACKGROUND", (0, 0), (-1, -1), C_TOC_BG),
        ]
    )
    hdr_bar = Table(
        [[Paragraph("Contents", STYLES["toc_title"])]],
        colWidths=[BODY_W],
    )
    hdr_bar.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), C_TOC_BG),
                ("LINEABOVE", (0, 0), (-1, 0), 2.0, C_ACCENT),
                ("LINEBELOW", (0, 0), (-1, 0), 0.5, C_LIGHT_RULE),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return [
        Spacer(1, 4),
        hdr_bar,
        toc,
        HRFlowable(width="100%", thickness=0.6, color=C_LIGHT_RULE, spaceBefore=0, spaceAfter=4),
        PageBreak(),
    ]


# ---------------------------------------------------------------------------
# Parse MANUAL.md -> Flowable Story
# ---------------------------------------------------------------------------
def build_story(md_text):
    story = []
    lines = md_text.splitlines()
    n = len(lines)
    i = 0
    bookmark_seq = 0
    toc_inserted = False
    in_appendix = False

    def next_key(prefix):
        nonlocal bookmark_seq
        bookmark_seq += 1
        return f"{prefix}_{bookmark_seq}"

    while i < n:
        raw = lines[i]
        s = raw.strip()

        # Skip blank lines
        if s == "":
            i += 1
            continue

        # Horizontal rule: insert TOC before the first major section divider;
        # omit redundant rules immediately preceding an H2 heading (H2 has its own accent rule).
        if re.fullmatch(r"\*\*\*|---|___", s):
            if not toc_inserted:
                story.extend(make_toc_flowables())
                toc_inserted = True
            else:
                j = i + 1
                while j < n and lines[j].strip() == "":
                    j += 1
                next_is_h2 = j < n and bool(re.match(r"^##\s+", lines[j].strip()))
                if not next_is_h2:
                    story.append(
                        HRFlowable(
                            width="100%",
                            thickness=0.6,
                            color=C_LIGHT_RULE,
                            spaceBefore=8,
                            spaceAfter=8,
                        )
                    )
            i += 1
            continue

        # Fenced code block (including indented ones inside bullets)
        m_fence = re.match(r"^(\s*)```", raw)
        if m_fence:
            indent_spaces = len(m_fence.group(1))
            code_lines = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1  # consume closing ```
            indent_pt = 16 if indent_spaces >= 2 else 0
            story.append(make_code_block(code_lines, indent_left=indent_pt))
            story.append(Spacer(1, 6))
            continue

        # Headings (# .. ####)
        m_hdr = re.match(r"^(#{1,4})\s+(.*)", s)
        if m_hdr:
            lvl = len(m_hdr.group(1))
            raw_title = m_hdr.group(2).strip()
            plain = strip_md_plain(raw_title)

            if lvl == 1:
                story.append(make_title_banner(plain))
                story.append(Spacer(1, 10))
            elif lvl == 2:
                if not toc_inserted:
                    story.extend(make_toc_flowables())
                    toc_inserted = True
                in_appendix = plain.lower().startswith("appendix")
                key = next_key("sec")
                h = SectionHeading(
                    inline_md(raw_title, code_size=11.5, code_bg=False),
                    STYLES["h2"],
                    level=0,
                    plain_title=plain,
                    bookmark_key=key,
                    draw_rule=True,
                )
                story.append(h)
            elif lvl == 3:
                key = next_key("sub")
                h = SectionHeading(
                    inline_md(raw_title, code_size=9.5, code_bg=False),
                    STYLES["h3"],
                    level=1,
                    plain_title=plain,
                    bookmark_key=key,
                )
                # In Appendix, keep recipe heading + its immediately following code block together
                if in_appendix and i + 1 < n:
                    j = i + 1
                    while j < n and lines[j].strip() == "":
                        j += 1
                    if j < n and lines[j].strip().startswith("```"):
                        code_lines = []
                        j += 1
                        while j < n and not lines[j].strip().startswith("```"):
                            code_lines.append(lines[j])
                            j += 1
                        if j < n:
                            j += 1
                        block = make_code_block(code_lines)
                        story.append(KeepTogether([h, block, Spacer(1, 5)]))
                        i = j
                        continue
                story.append(h)
            else:
                key = next_key("sub4")
                story.append(
                    SectionHeading(
                        inline_md(raw_title, code_size=8.6, code_bg=False),
                        STYLES["h4"],
                        level=2,
                        plain_title=plain,
                        bookmark_key=key,
                    )
                )
            i += 1
            continue

        # Markdown Table
        if s.startswith("|") and s.endswith("|"):
            tbl_rows = []
            while i < n:
                row_s = lines[i].strip()
                if not (row_s.startswith("|") and row_s.endswith("|")):
                    break
                cells = split_table_row(row_s)
                if not is_separator_row(cells):
                    tbl_rows.append(cells)
                i += 1
            story.append(make_table(tbl_rows))
            story.append(Spacer(1, 7))
            continue

        # Bulleted list item
        m_bul = re.match(r"^[-*+]\s+(.*)", s)
        if m_bul:
            story.append(
                Paragraph(
                    inline_md(m_bul.group(1)),
                    STYLES["bullet"],
                    bulletText="\u2022",
                )
            )
            i += 1
            continue

        # Numbered list item
        m_num = re.match(r"^(\d+\.)\s+(.*)", s)
        if m_num:
            story.append(
                Paragraph(
                    inline_md(m_num.group(2)),
                    STYLES["numlist"],
                    bulletText=m_num.group(1),
                )
            )
            i += 1
            continue

        # Italicized footer note line (e.g. final sync reminder)
        if s.startswith("*") and s.endswith("*") and not s.startswith("**"):
            story.append(Paragraph(inline_md(s), STYLES["footer_note"]))
            i += 1
            continue

        # Regular paragraph
        story.append(Paragraph(inline_md(s), STYLES["body"]))
        i += 1

    return story


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    with open(MD_PATH, "r", encoding="utf-8") as f:
        md_text = f.read()

    story = build_story(md_text)

    doc = ManualDocTemplate(
        PDF_PATH,
        pagesize=letter,
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOT,
        title="riscv-decomp — User Manual",
        author="riscv-decomp",
        subject="Command-line, GUI, Collaboration, Emulation & Architecture Reference",
    )
    frame = Frame(
        MARGIN_X,
        MARGIN_BOT,
        BODY_W,
        PAGE_H - MARGIN_TOP - MARGIN_BOT,
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
        id="main",
    )
    doc.addPageTemplates([PageTemplate(id="main_page", frames=[frame])])
    doc.multiBuild(story, canvasmaker=ManualCanvas)
    print(f"PDF written to {PDF_PATH}")


if __name__ == "__main__":
    main()
