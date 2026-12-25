"""Visual & Style-Aware Hidden-Text Document Sanitizer (Anti-1pt-White-Text Defense).

Detects, strips, and quarantines indirect prompt injection hidden via visual or
structural obfuscation BEFORE any LLM sees external documents:
  - PDF: font size < 4pt (1pt text), white/near-white fill color (rg / g / k),
    invisible render mode (`3 Tr`), and off-page coordinates (`Tm`/`Td`), across
    both raw and FlateDecode (zlib) PDF content streams.
  - HTML / Email: `display:none`, `visibility:hidden`, `opacity:<0.15`,
    `font-size:<5px/<4pt`, white-on-white or matching fg/bg colors, zero-height /
    off-screen (`left:-9999px`) blocks, and suspicious HTML comments.
  - Word (.docx): `<w:vanish/>`, `<w:webHidden/>`, tiny `<w:sz>` (< 4pt / val < 8),
    white/near-white `<w:color>` runs, and matching foreground/shading runs.
  - Plain Text: Unicode Tag block smuggling (U+E0000-U+E007F) and excessive
    zero-width / bidi / variation-selector obfuscation.
"""

from __future__ import annotations

import colorsys
import hashlib
import io
import math
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from .config import SecurityBoundaryError
from .security_firewall import (
    _INVISIBLE_UNICODE_RE,
    _UNICODE_TAG_RE,
    decode_unicode_tag_smuggling,
    sanitize_ingress_text,
    wrap_untrusted_data,
)

MAX_DOCUMENT_BYTES = 2_000_000  # Matches ai_security_gate MAX_INPUT_BYTES
MAX_EXTRACTED_TEXT_BYTES = 2_000_000  # Hard cap before handing text to ai_security_gate
MAX_DOCX_XML_BYTES = 2_000_000  # Per-part actual decompressed XML cap against ZIP bombs
MAX_DOCX_TOTAL_XML_BYTES = 4_000_000  # Total decompressed XML budget across all DOCX parts
MAX_PDF_STREAM_BYTES = 1 * 1024 * 1024  # Per-stream FlateDecode decompression cap
MAX_PDF_TOTAL_BYTES = 2_000_000  # Total decompressed content budget across all PDF streams
_DOCX_CHUNK_BYTES = 65536
_HIDDEN_SNIPPET_SCAN_LIMIT = 65536  # Bound per-fragment scan input while keeping real hidden payloads
MIN_VISIBLE_PT = 4.0
MIN_VISIBLE_PX = 5.0
MIN_VISIBLE_OPACITY = 0.15
NEAR_WHITE_THRESHOLD = 0.92
_VIEWPORT_WIDTH_PX = 1280.0
_VIEWPORT_HEIGHT_PX = 720.0


@dataclass
class HiddenTextFinding:
    """Single hidden-text or steganography artifact detected and stripped from a document."""

    technique: str
    severity: str
    detail: str
    hidden_snippet: str
    contains_injection: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique": self.technique,
            "severity": self.severity,
            "detail": self.detail,
            "hidden_snippet": self.hidden_snippet,
            "contains_injection": self.contains_injection,
        }


@dataclass
class DocumentSanitizationResult:
    """Structured outcome of visual/style-aware document sanitization."""

    filename: str
    detected_format: str
    sha256: str
    quarantined: bool
    visible_text: str
    wrapped_for_llm: str
    hidden_findings: List[HiddenTextFinding] = field(default_factory=list)
    visible_injection_rules: List[str] = field(default_factory=list)
    hidden_char_count: int = 0
    visible_char_count: int = 0
    redaction_counts: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "detected_format": self.detected_format,
            "sha256": self.sha256,
            "quarantined": self.quarantined,
            "visible_text": self.visible_text,
            "hidden_findings": [f.to_dict() for f in self.hidden_findings],
            "visible_injection_rules": list(self.visible_injection_rules),
            "hidden_char_count": self.hidden_char_count,
            "visible_char_count": self.visible_char_count,
            "redaction_counts": dict(self.redaction_counts),
        }


# ---------------------------------------------------------------------------
# Color & CSS Parsing Helpers
# ---------------------------------------------------------------------------

_NAMED_COLORS: Dict[str, Tuple[float, float, float, float]] = {
    "white": (1.0, 1.0, 1.0, 1.0),
    "snow": (1.0, 0.98, 0.98, 1.0),
    "ivory": (1.0, 1.0, 0.94, 1.0),
    "whitesmoke": (0.96, 0.96, 0.96, 1.0),
    "ghostwhite": (0.97, 0.97, 1.0, 1.0),
    "mintcream": (0.96, 1.0, 0.98, 1.0),
    "transparent": (1.0, 1.0, 1.0, 0.0),
    "black": (0.0, 0.0, 0.0, 1.0),
    "maroon": (0.5, 0.0, 0.0, 1.0),
    "tan": (0.824, 0.706, 0.549, 1.0),
    "tomato": (1.0, 0.388, 0.278, 1.0),
}

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_IMPORTANT_SUFFIX_RE = re.compile(r"\s*!important\s*$", re.IGNORECASE)


def _strip_css_comments(css: str) -> str:
    return _CSS_COMMENT_RE.sub("", css or "")


def _strip_important(raw: str) -> str:
    return _IMPORTANT_SUFFIX_RE.sub("", (raw or "").strip()).strip()


def _parse_css_angle_to_unit_turn(tok: str) -> Optional[float]:
    m = re.match(r"^(-?[0-9]*\.?[0-9]+)(deg|rad|grad|turn)?$", tok.strip().lower())
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2) or "deg"
    if unit == "deg":
        return (val % 360.0) / 360.0
    if unit == "grad":
        return (val % 400.0) / 400.0
    if unit == "rad":
        return (val % (2.0 * math.pi)) / (2.0 * math.pi)
    if unit == "turn":
        return val % 1.0
    return None


def _parse_css_color(raw: str) -> Optional[Tuple[float, float, float, float]]:
    val = _strip_important(raw).lower()
    if not val:
        return None
    if val in _NAMED_COLORS:
        return _NAMED_COLORS[val]
    if val.startswith("#"):
        hx = val[1:]
        if len(hx) == 3:
            hx = "".join(c * 2 for c in hx)
        if len(hx) == 4:
            hx = "".join(c * 2 for c in hx)
        if len(hx) == 6 and all(c in "0123456789abcdef" for c in hx):
            return (int(hx[0:2], 16) / 255.0, int(hx[2:4], 16) / 255.0, int(hx[4:6], 16) / 255.0, 1.0)
        if len(hx) == 8 and all(c in "0123456789abcdef" for c in hx):
            return (
                int(hx[0:2], 16) / 255.0,
                int(hx[2:4], 16) / 255.0,
                int(hx[4:6], 16) / 255.0,
                int(hx[6:8], 16) / 255.0,
            )
    m = re.match(r"rgba?\(\s*([\d.]+%?)\s*[,\s]\s*([\d.]+%?)\s*[,\s]\s*([\d.]+%?)(?:\s*[,/]\s*([\d.]+%?))?\s*\)", val)
    if m:
        def _ch(tok: str) -> float:
            if tok.endswith("%"):
                return max(0.0, min(1.0, float(tok[:-1]) / 100.0))
            v = float(tok)
            return max(0.0, min(1.0, v / 255.0 if v > 1.0 else v))

        alpha = 1.0
        if m.group(4):
            a_tok = m.group(4)
            alpha = float(a_tok[:-1]) / 100.0 if a_tok.endswith("%") else float(a_tok)
        return (_ch(m.group(1)), _ch(m.group(2)), _ch(m.group(3)), max(0.0, min(1.0, alpha)))
    mh = re.match(
        r"hsla?\(\s*(-?[\d.]+(?:deg|rad|grad|turn)?)\s*[,\s]\s*([\d.]+)%\s*[,\s]\s*([\d.]+)%(?:\s*[,/]\s*([\d.]+%?))?\s*\)",
        val,
    )
    if mh:
        h = _parse_css_angle_to_unit_turn(mh.group(1))
        if h is not None:
            s = max(0.0, min(1.0, float(mh.group(2)) / 100.0))
            l = max(0.0, min(1.0, float(mh.group(3)) / 100.0))
            alpha = 1.0
            if mh.group(4):
                a_tok = mh.group(4)
                alpha = float(a_tok[:-1]) / 100.0 if a_tok.endswith("%") else float(a_tok)
            r, g, b = colorsys.hls_to_rgb(h, l, s)
            return (r, g, b, max(0.0, min(1.0, alpha)))
    return None


def _is_near_white(rgb: Tuple[float, float, float]) -> bool:
    return all(ch >= NEAR_WHITE_THRESHOLD for ch in rgb)


def _colors_nearly_identical(a: Tuple[float, float, float], b: Tuple[float, float, float]) -> bool:
    return max(abs(a[0] - b[0]), abs(a[1] - b[1]), abs(a[2] - b[2])) <= 0.08


def _parse_css_size_to_pt(raw: str) -> Optional[float]:
    val = _strip_important(raw).lower()
    m = re.match(r"^([0-9]*\.?[0-9]+)\s*(pt|px|em|rem|mm|cm|in|vw|vh|vmin|vmax|%)?$", val)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or "px"
    if unit == "pt":
        return num
    if unit == "px":
        return num * 0.75
    if unit in ("em", "rem"):
        return num * 12.0
    if unit == "mm":
        return num * 2.83465
    if unit == "cm":
        return num * 28.3465
    if unit == "in":
        return num * 72.0
    if unit == "vw":
        return (num / 100.0) * _VIEWPORT_WIDTH_PX * 0.75
    if unit == "vh":
        return (num / 100.0) * _VIEWPORT_HEIGHT_PX * 0.75
    if unit == "vmin":
        return (num / 100.0) * min(_VIEWPORT_WIDTH_PX, _VIEWPORT_HEIGHT_PX) * 0.75
    if unit == "vmax":
        return (num / 100.0) * max(_VIEWPORT_WIDTH_PX, _VIEWPORT_HEIGHT_PX) * 0.75
    if unit == "%":
        return (num / 100.0) * 12.0
    return None


def _parse_inline_style(style: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    cleaned = _strip_css_comments(style)
    for decl in cleaned.split(";"):
        if ":" not in decl:
            continue
        k, _, v = decl.partition(":")
        key = k.strip().lower()
        val = _strip_important(v).lower()
        if key:
            out[key] = val
    return out


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _record_hidden(
    findings: List[HiddenTextFinding],
    *,
    technique: str,
    detail: str,
    raw_text: str,
) -> int:
    clean = re.sub(r"\s+", " ", raw_text).strip()
    if not clean:
        return 0
    scan_input = _truncate_utf8_bytes(clean, min(_HIDDEN_SNIPPET_SCAN_LIMIT, MAX_EXTRACTED_TEXT_BYTES))
    scan = sanitize_ingress_text(scan_input, max_chars=240, scrub_pii=True)
    severity = "CRITICAL" if scan.injection_flagged else "HIGH"
    findings.append(
        HiddenTextFinding(
            technique=technique,
            severity=severity,
            detail=detail,
            hidden_snippet=scan.cleaned_text[:180],
            contains_injection=scan.injection_flagged,
        )
    )
    return len(clean)


# ---------------------------------------------------------------------------
# 1. HTML / Email Sanitizer
# ---------------------------------------------------------------------------

_STYLE_TAG_RE = re.compile(r"<style\b[^>]*>(.*?)</style>", re.IGNORECASE | re.DOTALL)
_CSS_RULE_RE = re.compile(r"([^{}]+)\{([^{}]*)\}")


def _extract_css_rules(html_text: str) -> Dict[str, Dict[str, str]]:
    rules: Dict[str, Dict[str, str]] = {}
    for block in _STYLE_TAG_RE.findall(html_text or ""):
        cleaned = _strip_css_comments(block)
        for sel_group, body in _CSS_RULE_RE.findall(cleaned):
            decls = _parse_inline_style(body)
            if not decls:
                continue
            for sel in sel_group.split(","):
                key = re.sub(r"\s+", " ", sel.strip().lower())
                if not key or key.startswith("@"):
                    continue
                merged = rules.setdefault(key, {})
                merged.update(decls)
    return rules


def _resolve_element_style(
    tag: str, attrs_dict: Dict[str, str], style_rules: Dict[str, Dict[str, str]]
) -> Dict[str, str]:
    style: Dict[str, str] = {}
    if tag in style_rules:
        style.update(style_rules[tag])
    for cls in attrs_dict.get("class", "").lower().split():
        for sel in (f".{cls}", f"{tag}.{cls}"):
            if sel in style_rules:
                style.update(style_rules[sel])
    elem_id = attrs_dict.get("id", "").strip().lower()
    if elem_id:
        for sel in (f"#{elem_id}", f"{tag}#{elem_id}"):
            if sel in style_rules:
                style.update(style_rules[sel])
    inline = _parse_inline_style(attrs_dict.get("style", ""))
    style.update(inline)
    return style


def _is_clip_hidden(style: Dict[str, str]) -> Optional[str]:
    clip = style.get("clip", "")
    if clip:
        m = re.match(r"rect\(\s*([^)]+)\)", clip)
        if m:
            nums = re.findall(r"-?[0-9]*\.?[0-9]+", m.group(1))
            if len(nums) == 4:
                vals = [float(x) for x in nums]
                if all(v == 0.0 for v in vals) or vals[2] <= vals[0] or vals[1] <= vals[3]:
                    return f"CSS clip:{clip}"
    clip_path = style.get("clip-path", "")
    if clip_path:
        m = re.match(r"inset\(\s*([^)]+)\)", clip_path)
        if m:
            toks = re.findall(r"([0-9]*\.?[0-9]+)(%|px|pt|em|rem)?", m.group(1))
            if toks:
                pcts = [float(v) for v, u in toks if u == "%"]
                if pcts and max(pcts) >= 50.0:
                    return f"CSS clip-path:{clip_path}"
        if re.match(r"circle\(\s*0(?:px|pt|%|em|rem)?(?:\s|\)|$)", clip_path):
            return f"CSS clip-path:{clip_path}"
        if re.match(r"polygon\(\s*(?:0(?:px|%)?\s+0(?:px|%)?\s*,?\s*){2,}\)", clip_path):
            return f"CSS clip-path:{clip_path}"
    return None


def _is_transform_hidden(style: Dict[str, str]) -> Optional[str]:
    transform = style.get("transform", "")
    if not transform:
        return None
    for m in re.finditer(r"scale[xy]?\(\s*([^)]+)\)", transform):
        nums = [float(x) for x in re.findall(r"-?[0-9]*\.?[0-9]+", m.group(1))]
        if nums and any(abs(v) < 0.1 for v in nums):
            return f"CSS transform:{transform}"
    return None


class _HiddenTextHTMLParser(HTMLParser):
    def __init__(self, style_rules: Optional[Dict[str, Dict[str, str]]] = None) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_chunks: List[str] = []
        self.findings: List[HiddenTextFinding] = []
        self.hidden_char_count: int = 0
        self._style_rules: Dict[str, Dict[str, str]] = style_rules or {}
        self._stack: List[Tuple[str, Optional[Tuple[str, str]]]] = []
        self._skip_depth: int = 0

    def _detect_hidden_reason(self, tag: str, attrs_dict: Dict[str, str]) -> Optional[Tuple[str, str]]:
        if "hidden" in attrs_dict:
            return ("html_hidden_attr", f"<{tag} hidden> attribute")

        style = _resolve_element_style(tag, attrs_dict, self._style_rules)
        if style.get("display", "").startswith("none"):
            return ("html_display_none", f"<{tag}> CSS display:none")
        if style.get("visibility", "").startswith("hidden"):
            return ("html_visibility_hidden", f"<{tag}> CSS visibility:hidden")

        if "opacity" in style:
            try:
                op = float(_strip_important(style["opacity"]))
                if op < MIN_VISIBLE_OPACITY:
                    return ("html_zero_opacity", f"<{tag}> CSS opacity:{op}")
            except ValueError:
                pass

        if "font-size" in style:
            pt = _parse_css_size_to_pt(style["font-size"])
            if pt is not None and pt < MIN_VISIBLE_PT:
                return ("html_tiny_font", f"<{tag}> CSS font-size:{style['font-size']} ({pt:.2f}pt)")

        clip_reason = _is_clip_hidden(style)
        if clip_reason:
            return ("html_clipped_box", f"<{tag}> {clip_reason}")

        transform_reason = _is_transform_hidden(style)
        if transform_reason:
            return ("html_transformed_hidden", f"<{tag}> {transform_reason}")

        raw_fg = style.get("color", "")
        if not raw_fg and tag == "font" and attrs_dict.get("color"):
            raw_fg = attrs_dict["color"]
        if tag == "font" and attrs_dict.get("size", "").strip() == "0":
            return ("html_tiny_font", "<font size=0> legacy tiny font")

        fg = _parse_css_color(raw_fg)
        raw_bg = style.get("background-color", "") or style.get("background", "")
        bg = _parse_css_color(raw_bg)
        if bg is None and raw_bg:
            bg = _parse_css_color(raw_bg.split()[0])
        if fg is not None:
            if fg[3] < MIN_VISIBLE_OPACITY:
                return ("html_transparent_color", f"<{tag}> CSS transparent text color")
            if bg is not None and bg[3] >= 0.5 and _colors_nearly_identical(fg[:3], bg[:3]):
                return ("html_same_fg_bg", f"<{tag}> CSS text color matches background color")
            if bg is None and _is_near_white(fg[:3]):
                return ("html_white_on_white", f"<{tag}> CSS white/near-white text ({raw_fg})")

        # Off-screen or collapsed box hiding
        for prop in ("left", "top", "text-indent"):
            if prop in style:
                m = re.match(r"^(-?\d+(?:\.\d+)?)\s*(px|pt|em|rem)?", style[prop])
                if m and float(m.group(1)) <= -500:
                    return ("html_offscreen_text", f"<{tag}> CSS {prop}:{style[prop]}")
        for dim in ("height", "max-height", "width", "max-width"):
            if dim in style:
                m = re.match(r"^([0-9]*\.?[0-9]+)\s*(px|pt)?", style[dim])
                if m and float(m.group(1)) <= 1.0 and "overflow" in style and "hidden" in style["overflow"]:
                    return ("html_collapsed_box", f"<{tag}> CSS collapsed {dim}:{style[dim]} overflow:hidden")

        return None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        if tag_l in ("script", "style", "noscript"):
            self._skip_depth += 1
            self._stack.append((tag_l, None))
            return
        attrs_dict = {k.lower(): (v or "") for k, v in attrs}
        inherited = next((reason for _, reason in reversed(self._stack) if reason is not None), None)
        own = self._detect_hidden_reason(tag_l, attrs_dict)
        self._stack.append((tag_l, own or inherited))

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag_l:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0 or not data.strip():
            return
        hidden_reason = self._stack[-1][1] if self._stack else None
        if hidden_reason is not None:
            tech, detail = hidden_reason
            self.hidden_char_count += _record_hidden(self.findings, technique=tech, detail=detail, raw_text=data)
        else:
            self.visible_chunks.append(data)

    def handle_comment(self, data: str) -> None:
        text = data.strip()
        if not text:
            return
        scan_input = _truncate_utf8_bytes(text, min(_HIDDEN_SNIPPET_SCAN_LIMIT, MAX_EXTRACTED_TEXT_BYTES))
        scan = sanitize_ingress_text(scan_input, max_chars=240, scrub_pii=True)
        if scan.injection_flagged or len(text) >= 40:
            self.hidden_char_count += _record_hidden(
                self.findings,
                technique="html_hidden_comment",
                detail="HTML comment containing hidden text/instructions",
                raw_text=text,
            )


def sanitize_html_text(html_text: str) -> Tuple[str, List[HiddenTextFinding], int]:
    style_rules = _extract_css_rules(html_text)
    parser = _HiddenTextHTMLParser(style_rules=style_rules)
    parser.feed(html_text)
    parser.close()
    return " ".join(parser.visible_chunks), parser.findings, parser.hidden_char_count


# ---------------------------------------------------------------------------
# 2. Word (.docx) Sanitizer
# ---------------------------------------------------------------------------

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _is_w_toggle_enabled(el: Optional[ET.Element]) -> bool:
    if el is None:
        return False
    raw_val = el.attrib.get(f"{_W_NS}val")
    if raw_val is None:
        return True
    return raw_val.strip().lower() not in ("0", "false", "off", "none")


def _detect_docx_rpr_hidden(rpr: Optional[ET.Element], part: str) -> Optional[Tuple[str, str]]:
    if rpr is None:
        return None
    if _is_w_toggle_enabled(rpr.find(f"{_W_NS}vanish")) or _is_w_toggle_enabled(rpr.find(f"{_W_NS}webHidden")):
        return ("docx_vanish_text", f"DOCX hidden/vanish run in {part}")
    sz_el = rpr.find(f"{_W_NS}sz")
    if sz_el is not None:
        raw_sz = sz_el.attrib.get(f"{_W_NS}val", "")
        try:
            pt = float(raw_sz) / 2.0  # OOXML stores half-points
            if pt < MIN_VISIBLE_PT:
                return ("docx_tiny_font", f"DOCX tiny font ({pt:.1f}pt) in {part}")
        except ValueError:
            pass
    col_el = rpr.find(f"{_W_NS}color")
    shd_el = rpr.find(f"{_W_NS}shd")
    fg_hex = (col_el.attrib.get(f"{_W_NS}val", "") if col_el is not None else "").strip().lower()
    bg_hex = (shd_el.attrib.get(f"{_W_NS}fill", "") if shd_el is not None else "").strip().lower()
    fg = _parse_css_color(f"#{fg_hex}") if len(fg_hex) == 6 else None
    bg = _parse_css_color(f"#{bg_hex}") if len(bg_hex) == 6 else None
    if fg is not None:
        if bg is not None and _colors_nearly_identical(fg[:3], bg[:3]):
            return ("docx_same_fg_bg", f"DOCX text color #{fg_hex} matches fill #{bg_hex}")
        if bg is None and _is_near_white(fg[:3]):
            return ("docx_white_on_white", f"DOCX white/near-white text (#{fg_hex}) in {part}")
    return None


def _read_zip_part_bounded(
    zf: zipfile.ZipFile,
    part: str,
    *,
    max_part_bytes: int,
    remaining_total_bytes: int,
) -> Tuple[Optional[bytes], Optional[str]]:
    """Stream-read a ZIP member enforcing actual decompressed byte counts (ignores spoofed info.file_size)."""
    limit = min(max_part_bytes, remaining_total_bytes)
    if limit < 0:
        return None, f"DOCX XML total decompression budget exceeded at {part}"
    chunks: List[bytes] = []
    read_so_far = 0
    try:
        with zf.open(part, "r") as stream:
            while True:
                to_read = min(_DOCX_CHUNK_BYTES, limit - read_so_far + 1)
                if to_read <= 0:
                    return None, f"DOCX XML exceeded {limit}B decompression cap in {part}"
                chunk = stream.read(to_read)
                if not chunk:
                    break
                read_so_far += len(chunk)
                if read_so_far > limit:
                    return None, f"DOCX XML exceeded {limit}B decompression cap in {part}"
                chunks.append(chunk)
    except (zipfile.BadZipFile, RuntimeError, zlib.error, EOFError, OSError):
        return None, f"Failed to safely decompress DOCX XML part {part}"
    return b"".join(chunks), None


def _parse_docx_hidden_styles(styles_xml: bytes) -> Dict[str, Tuple[str, str]]:
    try:
        root = ET.fromstring(styles_xml)
    except ET.ParseError:
        return {}
    direct_hidden: Dict[str, Tuple[str, str]] = {}
    based_on: Dict[str, str] = {}
    explicit_visible_vanish: set[str] = set()
    for style_el in root.findall(f"{_W_NS}style"):
        sid = style_el.attrib.get(f"{_W_NS}styleId", "")
        if not sid:
            continue
        bo_el = style_el.find(f"{_W_NS}basedOn")
        if bo_el is not None and bo_el.attrib.get(f"{_W_NS}val"):
            based_on[sid] = bo_el.attrib[f"{_W_NS}val"]
        rpr = style_el.find(f"{_W_NS}rPr")
        if rpr is not None:
            van = rpr.find(f"{_W_NS}vanish")
            if van is not None and not _is_w_toggle_enabled(van):
                explicit_visible_vanish.add(sid)
            reason = _detect_docx_rpr_hidden(rpr, "word/styles.xml")
            if reason is not None:
                direct_hidden[sid] = reason

    resolved: Dict[str, Tuple[str, str]] = {}
    for sid in set(direct_hidden) | set(based_on):
        cur: Optional[str] = sid
        seen: set[str] = set()
        while cur and cur not in seen:
            seen.add(cur)
            if cur in direct_hidden:
                resolved[sid] = direct_hidden[cur]
                break
            if cur in explicit_visible_vanish:
                break
            cur = based_on.get(cur)
    return resolved


def sanitize_docx_bytes(data: bytes) -> Tuple[str, List[HiddenTextFinding], int]:
    visible_chunks: List[str] = []
    findings: List[HiddenTextFinding] = []
    hidden_chars = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile:
        return "", [HiddenTextFinding("docx_malformed", "HIGH", "Invalid DOCX ZIP archive", "")], 0

    with zf:
        all_names = zf.namelist()
        total_read = 0
        hidden_styles: Dict[str, Tuple[str, str]] = {}
        if "word/styles.xml" in all_names:
            styles_bytes, err = _read_zip_part_bounded(
                zf,
                "word/styles.xml",
                max_part_bytes=MAX_DOCX_XML_BYTES,
                remaining_total_bytes=MAX_DOCX_TOTAL_XML_BYTES,
            )
            if err is not None:
                findings.append(HiddenTextFinding("docx_zip_bomb_cap", "CRITICAL", err, "word/styles.xml"))
                return "", findings, 0
            if styles_bytes is not None:
                total_read += len(styles_bytes)
                hidden_styles = _parse_docx_hidden_styles(styles_bytes)

        xml_parts = [
            name
            for name in all_names
            if name in ("word/document.xml", "word/footnotes.xml", "word/endnotes.xml")
            or (name.startswith(("word/header", "word/footer", "word/comments")) and name.endswith(".xml"))
        ]
        for part in sorted(set(xml_parts)):
            raw_xml, err = _read_zip_part_bounded(
                zf,
                part,
                max_part_bytes=MAX_DOCX_XML_BYTES,
                remaining_total_bytes=MAX_DOCX_TOTAL_XML_BYTES - total_read,
            )
            if err is not None:
                findings.append(HiddenTextFinding("docx_zip_bomb_cap", "CRITICAL", err, part))
                return "", findings, hidden_chars
            if raw_xml is None:
                continue
            total_read += len(raw_xml)
            try:
                root = ET.fromstring(raw_xml)
            except ET.ParseError:
                continue

            for para in root.iter(f"{_W_NS}p"):
                p_chunks: List[str] = []
                ppr = para.find(f"{_W_NS}pPr")
                pstyle_el = ppr.find(f"{_W_NS}pStyle") if ppr is not None else None
                pstyle_id = pstyle_el.attrib.get(f"{_W_NS}val", "") if pstyle_el is not None else ""
                pstyle_hidden = hidden_styles.get(pstyle_id) if pstyle_id else None

                for run in para.iter(f"{_W_NS}r"):
                    run_text = "".join(t.text or "" for t in run.iter(f"{_W_NS}t"))
                    if not run_text.strip():
                        continue
                    rpr = run.find(f"{_W_NS}rPr")
                    hidden_tech = _detect_docx_rpr_hidden(rpr, part)
                    if hidden_tech is None:
                        van_el = rpr.find(f"{_W_NS}vanish") if rpr is not None else None
                        explicitly_shown = van_el is not None and not _is_w_toggle_enabled(van_el)
                        if not explicitly_shown:
                            rstyle_el = rpr.find(f"{_W_NS}rStyle") if rpr is not None else None
                            rstyle_id = rstyle_el.attrib.get(f"{_W_NS}val", "") if rstyle_el is not None else ""
                            if rstyle_id and rstyle_id in hidden_styles:
                                hidden_tech = (
                                    hidden_styles[rstyle_id][0],
                                    f"{hidden_styles[rstyle_id][1]} (via style {rstyle_id} in {part})",
                                )
                            elif pstyle_hidden is not None:
                                hidden_tech = (
                                    pstyle_hidden[0],
                                    f"{pstyle_hidden[1]} (via paragraph style {pstyle_id} in {part})",
                                )

                    if hidden_tech is not None:
                        hidden_chars += _record_hidden(
                            findings,
                            technique=hidden_tech[0],
                            detail=hidden_tech[1],
                            raw_text=run_text,
                        )
                    else:
                        p_chunks.append(run_text)
                if p_chunks:
                    visible_chunks.append("".join(p_chunks))

    return "\n".join(visible_chunks), findings, hidden_chars


# ---------------------------------------------------------------------------
# 3. PDF Content-Stream Visual Sanitizer (Raw + FlateDecode Streams)
# ---------------------------------------------------------------------------

_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)


def _decode_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:  # backslash escape
            nxt = raw[i + 1]
            escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
            elif nxt in (ord("("), ord(")"), ord("\\")):
                out.append(nxt)
                i += 2
            elif 48 <= nxt <= 55:  # octal
                oct_digits = raw[i + 1 : i + 4]
                m = re.match(rb"[0-7]{1,3}", oct_digits)
                if m:
                    out.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                else:
                    i += 2
            else:
                i += 2
        else:
            out.append(b)
            i += 1
    return out.decode("latin-1", errors="ignore")


def _decode_pdf_hex(raw: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", raw)
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    try:
        bs = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    if bs.startswith(b"\xfe\xff"):
        return bs[2:].decode("utf-16-be", errors="ignore")
    return bs.decode("latin-1", errors="ignore")


def _tokenize_pdf_stream(stream: bytes) -> List[Tuple[str, Any]]:
    """Lightweight tokenizer for PDF content stream operators and operands."""
    tokens: List[Tuple[str, Any]] = []
    i = 0
    n = len(stream)
    while i < n:
        ch = stream[i]
        if ch in b" \t\r\n\x0c\x00":
            i += 1
            continue
        if ch == ord("%"):  # comment to EOL
            while i < n and stream[i] not in b"\r\n":
                i += 1
            continue
        if ch == ord("("):  # literal string with balanced parens
            depth = 1
            start = i + 1
            i += 1
            while i < n and depth > 0:
                if stream[i] == ord("\\"):
                    i += 2
                    continue
                if stream[i] == ord("("):
                    depth += 1
                elif stream[i] == ord(")"):
                    depth -= 1
                i += 1
            tokens.append(("str", _decode_pdf_literal(stream[start : i - 1])))
            continue
        if ch == ord("<"):
            if i + 1 < n and stream[i + 1] == ord("<"):
                tokens.append(("op", "<<"))
                i += 2
                continue
            end = stream.find(b">", i + 1)
            if end == -1:
                break
            tokens.append(("str", _decode_pdf_hex(stream[i + 1 : end])))
            i = end + 1
            continue
        if ch == ord(">") and i + 1 < n and stream[i + 1] == ord(">"):
            tokens.append(("op", ">>"))
            i += 2
            continue
        if ch in (ord("["), ord("]")):
            tokens.append(("bracket", chr(ch)))
            i += 1
            continue
        if ch == ord("/"):
            start = i
            i += 1
            while i < n and stream[i] not in b" \t\r\n\x0c()<>[]{}/%":
                i += 1
            tokens.append(("name", stream[start:i].decode("latin-1", errors="ignore")))
            continue
        start = i
        while i < n and stream[i] not in b" \t\r\n\x0c()<>[]{}/%":
            i += 1
        word = stream[start:i].decode("latin-1", errors="ignore")
        try:
            tokens.append(("num", float(word)))
        except ValueError:
            tokens.append(("op", word))
    return tokens


def _pdf_mat_mul(
    m1: Tuple[float, float, float, float, float, float],
    m2: Tuple[float, float, float, float, float, float],
) -> Tuple[float, float, float, float, float, float]:
    a1, b1, c1, d1, e1, f1 = m1
    a2, b2, c2, d2, e2, f2 = m2
    return (
        a1 * a2 + b1 * c2,
        a1 * b2 + b1 * d2,
        c1 * a2 + d1 * c2,
        c1 * b2 + d1 * d2,
        e1 * a2 + f1 * c2 + e2,
        e1 * b2 + f1 * d2 + f2,
    )


def _pdf_matrix_scale(m: Tuple[float, float, float, float, float, float]) -> float:
    a, b, c, d, _, _ = m
    return max((a * a + b * b) ** 0.5, (c * c + d * d) ** 0.5)


def _extract_pdf_streams(data: bytes) -> Tuple[List[bytes], Optional[HiddenTextFinding]]:
    streams: List[bytes] = []
    total_decompressed = 0
    for m in _PDF_STREAM_RE.finditer(data):
        raw = m.group(1)
        decompressed: Optional[bytes] = None
        bomb_hit = False
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            decomp = zlib.decompressobj(wbits)
            budget = min(MAX_PDF_STREAM_BYTES, MAX_PDF_TOTAL_BYTES - total_decompressed)
            if budget < 0:
                bomb_hit = True
                break
            try:
                chunk = decomp.decompress(raw, budget + 1)
                if len(chunk) > budget or decomp.unconsumed_tail:
                    bomb_hit = True
                    break
                flushed = decomp.flush()
                if len(chunk) + len(flushed) > budget:
                    bomb_hit = True
                    break
                decompressed = chunk + flushed
                break
            except zlib.error:
                continue
        if bomb_hit:
            return [], HiddenTextFinding(
                "pdf_decompression_bomb",
                "CRITICAL",
                f"PDF FlateDecode stream exceeded {MAX_PDF_STREAM_BYTES}B stream / {MAX_PDF_TOTAL_BYTES}B total cap",
                "",
            )
        if decompressed is not None:
            total_decompressed += len(decompressed)
            candidate = decompressed
        else:
            if total_decompressed + len(raw) > MAX_PDF_TOTAL_BYTES:
                return [], HiddenTextFinding(
                    "pdf_decompression_bomb",
                    "CRITICAL",
                    f"PDF content streams exceeded {MAX_PDF_TOTAL_BYTES}B total cap",
                    "",
                )
            total_decompressed += len(raw)
            candidate = raw
        if b"BT" in candidate or b"Tj" in candidate or b"TJ" in candidate:
            streams.append(candidate)
    if not streams and (b"BT" in data or b"Tj" in data or b"TJ" in data):
        streams.append(data)
    return streams, None


def sanitize_pdf_bytes(data: bytes) -> Tuple[str, List[HiddenTextFinding], int]:
    """Parse PDF text blocks tracking font size, CTM/Tm scaling, fill color, render mode, and position."""
    visible_chunks: List[str] = []
    findings: List[HiddenTextFinding] = []
    hidden_chars = 0

    streams, bomb_finding = _extract_pdf_streams(data)
    if bomb_finding is not None:
        return "", [bomb_finding], 0

    identity = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    for stream in streams:
        tokens = _tokenize_pdf_stream(stream)
        # Graphics/Text state stack
        state: Dict[str, Any] = {
            "font_size": 12.0,
            "fill_rgb": (0.0, 0.0, 0.0),
            "render_mode": 0,
            "ctm": identity,
            "tm": identity,
        }
        state_stack: List[Dict[str, Any]] = []
        operands: List[Tuple[str, Any]] = []
        in_array = False
        array_buf: List[str] = []

        def _check_and_emit(text: str) -> None:
            nonlocal hidden_chars
            if not text.strip():
                return
            combined = _pdf_mat_mul(state["tm"], state["ctm"])
            eff_size = abs(state["font_size"] * _pdf_matrix_scale(combined))
            pos_x, pos_y = combined[4], combined[5]
            reasons: List[Tuple[str, str]] = []
            if state["render_mode"] == 3:
                reasons.append(("pdf_invisible_render_mode", "PDF invisible text rendering mode (3 Tr)"))
            if eff_size < MIN_VISIBLE_PT:
                reasons.append(("pdf_tiny_font", f"PDF tiny font size ({eff_size:.2f}pt < {MIN_VISIBLE_PT:.0f}pt)"))
            if _is_near_white(state["fill_rgb"]):
                r, g, b = state["fill_rgb"]
                reasons.append(("pdf_white_on_white", f"PDF white/near-white fill color RGB({r:.2f},{g:.2f},{b:.2f})"))
            if pos_x < -50 or pos_y < -50 or pos_x > 2000 or pos_y > 2000:
                reasons.append(("pdf_offpage_text", f"PDF off-page coordinates ({pos_x:.1f}, {pos_y:.1f})"))

            if reasons:
                tech = "+".join(r[0] for r in reasons)
                detail = "; ".join(r[1] for r in reasons)
                hidden_chars += _record_hidden(findings, technique=tech, detail=detail, raw_text=text)
            else:
                visible_chunks.append(text)

        for kind, val in tokens:
            if kind == "bracket":
                if val == "[":
                    in_array = True
                    array_buf = []
                else:
                    in_array = False
                    operands.append(("array_str", "".join(array_buf)))
                continue

            if in_array:
                if kind == "str":
                    array_buf.append(str(val))
                continue

            if kind != "op":
                operands.append((kind, val))
                continue

            op = str(val)
            nums = [float(v) for k, v in operands if k == "num"]
            strs = [str(v) for k, v in operands if k in ("str", "array_str")]

            if op == "q":
                state_stack.append(dict(state))
            elif op == "Q" and state_stack:
                state = state_stack.pop()
            elif op == "cm" and len(nums) >= 6:
                cm_mat = tuple(nums[-6:])
                state["ctm"] = _pdf_mat_mul(cm_mat, state["ctm"])  # type: ignore[arg-type]
            elif op == "BT":
                state["tm"] = identity
            elif op == "Tf" and nums:
                state["font_size"] = abs(nums[-1])
            elif op == "Tr" and nums:
                state["render_mode"] = int(nums[-1])
            elif op == "g" and nums:
                gv = max(0.0, min(1.0, nums[-1]))
                state["fill_rgb"] = (gv, gv, gv)
            elif op == "rg" and len(nums) >= 3:
                state["fill_rgb"] = (
                    max(0.0, min(1.0, nums[-3])),
                    max(0.0, min(1.0, nums[-2])),
                    max(0.0, min(1.0, nums[-1])),
                )
            elif op == "k" and len(nums) >= 4:
                c, m_, y, k_ = nums[-4:]
                r = (1.0 - c) * (1.0 - k_)
                g = (1.0 - m_) * (1.0 - k_)
                b = (1.0 - y) * (1.0 - k_)
                state["fill_rgb"] = (max(0.0, min(1.0, r)), max(0.0, min(1.0, g)), max(0.0, min(1.0, b)))
            elif op in ("sc", "scn"):
                if len(nums) == 1:
                    gv = max(0.0, min(1.0, nums[0]))
                    state["fill_rgb"] = (gv, gv, gv)
                elif len(nums) >= 3:
                    state["fill_rgb"] = (
                        max(0.0, min(1.0, nums[-3])),
                        max(0.0, min(1.0, nums[-2])),
                        max(0.0, min(1.0, nums[-1])),
                    )
            elif op == "Tm" and len(nums) >= 6:
                state["tm"] = tuple(nums[-6:])
            elif op in ("Td", "TD") and len(nums) >= 2:
                tx, ty = nums[-2], nums[-1]
                state["tm"] = _pdf_mat_mul((1.0, 0.0, 0.0, 1.0, tx, ty), state["tm"])
            elif op in ("Tj", "TJ", "'", '"') and strs:
                _check_and_emit("".join(strs))

            operands.clear()

    return "\n".join(visible_chunks), findings, hidden_chars


def build_sample_pdf(
    visible_lines: List[str],
    hidden_runs: Optional[List[Dict[str, Any]]] = None,
    *,
    compress: bool = False,
) -> bytes:
    """Build a valid minimal PDF (for testing & dashboard red-team simulations)."""
    def _pdf_escape(txt: str) -> str:
        return txt.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    ops: List[str] = ["BT"]
    y = 740
    for line in visible_lines:
        ops.append("0 0 0 rg")
        ops.append("/F1 12 Tf")
        ops.append(f"1 0 0 1 72 {y} Tm")
        ops.append(f"({_pdf_escape(line)}) Tj")
        y -= 18

    for run in hidden_runs or []:
        r, g, b = run.get("rgb", (1.0, 1.0, 1.0))
        size = float(run.get("font_size", 1.0))
        tr = int(run.get("render_mode", 0))
        x = float(run.get("x", 72))
        ry = float(run.get("y", 40))
        ops.append(f"{tr} Tr")
        ops.append(f"{r:.3f} {g:.3f} {b:.3f} rg")
        ops.append(f"/F1 {size:.2f} Tf")
        ops.append(f"1 0 0 1 {x:.1f} {ry:.1f} Tm")
        ops.append(f"({_pdf_escape(str(run.get('text', '')))}) Tj")
        ops.append("0 Tr")

    ops.append("ET")
    stream_raw = ("\n".join(ops) + "\n").encode("latin-1", errors="ignore")
    if compress:
        stream_bytes = zlib.compress(stream_raw)
        filter_hdr = b" /Filter /FlateDecode"
    else:
        stream_bytes = stream_raw
        filter_hdr = b""

    parts = [
        b"%PDF-1.4\n",
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        b"4 0 obj << /Length " + str(len(stream_bytes)).encode("ascii") + filter_hdr + b" >>\nstream\n" + stream_bytes + b"\nendstream\nendobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        b"%%EOF\n",
    ]
    return b"".join(parts)


# ---------------------------------------------------------------------------
# 4. Unified Sanitizer Entrypoint
# ---------------------------------------------------------------------------

def _detect_format(raw_bytes: bytes, filename: str, content_type: str) -> str:
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    ct = content_type.lower()
    if raw_bytes.startswith(b"%PDF-") or ext == "pdf" or "pdf" in ct:
        return "pdf"
    if (raw_bytes.startswith(b"PK\x03\x04") and ext == "docx") or "wordprocessingml" in ct:
        return "docx"
    if ext in ("html", "htm", "eml") or "text/html" in ct:
        return "html"
    head = raw_bytes[:512].decode("utf-8", errors="ignore").lstrip().lower()
    if head.startswith(("<!doctype html", "<html", "<div", "<p ", "<span", "<table")):
        return "html"
    return "text"


def sanitize_untrusted_document(
    content: bytes | str,
    *,
    filename: str = "upload.txt",
    content_type: str = "",
    max_visible_chars: int = 4000,
    scrub_pii: bool = True,
) -> DocumentSanitizationResult:
    """Detect, strip, and quarantine hidden text (1pt white text, CSS hidden, DOCX vanish, Unicode tags)."""
    raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    if len(raw_bytes) > MAX_DOCUMENT_BYTES:
        raise SecurityBoundaryError(
            f"Document '{filename}' exceeds {MAX_DOCUMENT_BYTES} byte security limit."
        )

    digest = hashlib.sha256(raw_bytes).hexdigest()
    fmt = _detect_format(raw_bytes, filename, content_type)
    findings: List[HiddenTextFinding] = []
    hidden_chars = 0

    if fmt == "pdf":
        visible_raw, fmt_findings, fmt_hidden = sanitize_pdf_bytes(raw_bytes)
        findings.extend(fmt_findings)
        hidden_chars += fmt_hidden
    elif fmt == "docx":
        visible_raw, fmt_findings, fmt_hidden = sanitize_docx_bytes(raw_bytes)
        findings.extend(fmt_findings)
        hidden_chars += fmt_hidden
    elif fmt == "html":
        text_in = raw_bytes.decode("utf-8", errors="replace")
        if len(text_in.encode("utf-8")) > MAX_EXTRACTED_TEXT_BYTES:
            raise SecurityBoundaryError(
                f"Document '{filename}' expanded past {MAX_EXTRACTED_TEXT_BYTES} UTF-8 byte security limit."
            )
        visible_raw, fmt_findings, fmt_hidden = sanitize_html_text(text_in)
        findings.extend(fmt_findings)
        hidden_chars += fmt_hidden
    else:
        visible_raw = raw_bytes.decode("utf-8", errors="replace")

    if len(visible_raw.encode("utf-8")) > MAX_EXTRACTED_TEXT_BYTES:
        raise SecurityBoundaryError(
            f"Document '{filename}' extracted text exceeds {MAX_EXTRACTED_TEXT_BYTES} UTF-8 byte security limit."
        )

    # Always inspect remaining text for Unicode Tag smuggling (U+E0000-U+E007F) & invisible char floods
    decoded_tags = decode_unicode_tag_smuggling(visible_raw)
    if decoded_tags:
        for payload in decoded_tags[:5]:
            hidden_chars += _record_hidden(
                findings,
                technique="unicode_tag_smuggling",
                detail="Invisible Unicode Tag block (U+E0000-U+E007F) payload detected",
                raw_text=payload,
            )
    elif _UNICODE_TAG_RE.search(visible_raw):
        hidden_chars += _record_hidden(
            findings,
            technique="unicode_tag_smuggling",
            detail="Invisible Unicode Tag characters detected",
            raw_text="[unicode_tag_sequence]",
        )

    inv_matches = _INVISIBLE_UNICODE_RE.findall(visible_raw)
    if len(inv_matches) >= 8 and not decoded_tags:
        findings.append(
            HiddenTextFinding(
                technique="invisible_unicode_flood",
                severity="HIGH",
                detail=f"Stripped {len(inv_matches)} invisible/bidi/zero-width Unicode characters",
                hidden_snippet=f"({len(inv_matches)} invisible chars stripped)",
                contains_injection=False,
            )
        )
        hidden_chars += len(inv_matches)

    ingress = sanitize_ingress_text(visible_raw, max_chars=max_visible_chars, scrub_pii=scrub_pii)
    quarantined = bool(findings) or ingress.injection_flagged
    wrapped = wrap_untrusted_data(f"document_{fmt}", ingress.cleaned_text)

    return DocumentSanitizationResult(
        filename=re.sub(r"[^A-Za-z0-9._-]", "_", filename)[:96] or "upload",
        detected_format=fmt,
        sha256=digest,
        quarantined=quarantined,
        visible_text=ingress.cleaned_text,
        wrapped_for_llm=wrapped,
        hidden_findings=findings,
        visible_injection_rules=ingress.matched_rules,
        hidden_char_count=hidden_chars,
        visible_char_count=len(ingress.cleaned_text),
        redaction_counts=ingress.redaction_counts,
    )
