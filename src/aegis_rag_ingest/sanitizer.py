"""Deterministic DOM decontamination, CSS stealth stripping, Unicode smuggling purge & Markdown formatter."""

from __future__ import annotations

import re
import unicodedata

from bs4 import BeautifulSoup, Comment, NavigableString, Tag

from aegis_rag_ingest.models import SanitizationReport

EXECUTABLE_AND_NOISE_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "style",
        "noscript",
        "iframe",
        "object",
        "embed",
        "svg",
        "template",
        "nav",
        "footer",
        "aside",
    }
)

_HIDDEN_STYLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"display\s*:\s*none", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*hidden", re.IGNORECASE),
    re.compile(r"opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*0(?:[a-z%]+)?(?:\s*;|$)", re.IGNORECASE),
    re.compile(r"text-indent\s*:\s*-\d{3,}", re.IGNORECASE),
)

_UNICODE_TAG_START = 0xE0000
_UNICODE_TAG_END = 0xE007F


def _strip_suspicious_unicode(text: str, hidden_payloads: list[str]) -> tuple[str, int, int]:
    """Strip Unicode Tags block (U+E0000-U+E007F) & Format chars (Cf), decoding ASCII tag runs."""
    out_chars: list[str] = []
    decoded_tag_chars: list[str] = []
    tags_stripped = 0
    cf_stripped = 0

    def _flush_tag_buffer() -> None:
        if decoded_tag_chars:
            decoded = "".join(decoded_tag_chars).strip()
            if decoded:
                hidden_payloads.append(decoded)
            decoded_tag_chars.clear()

    for ch in text:
        cp = ord(ch)
        if _UNICODE_TAG_START <= cp <= _UNICODE_TAG_END:
            tags_stripped += 1
            ascii_cp = cp - _UNICODE_TAG_START
            if 0x20 <= ascii_cp <= 0x7E:
                decoded_tag_chars.append(chr(ascii_cp))
            continue
        _flush_tag_buffer()
        if unicodedata.category(ch) == "Cf":
            cf_stripped += 1
            continue
        out_chars.append(ch)

    _flush_tag_buffer()
    normalized = unicodedata.normalize("NFKC", "".join(out_chars))
    return normalized, tags_stripped, cf_stripped


def _is_hidden_tag(tag: Tag) -> bool:
    if tag.attrs is None:
        return False
    if tag.has_attr("hidden"):
        return True
    aria_hidden = tag.get("aria-hidden")
    if isinstance(aria_hidden, str) and aria_hidden.strip().lower() == "true":
        return True
    style = tag.get("style")
    if isinstance(style, str) and style.strip():
        return any(pattern.search(style) for pattern in _HIDDEN_STYLE_PATTERNS)
    return False


def _render_block_text(node: Tag) -> str:
    raw = node.get_text(" ", strip=True)
    return re.sub(r"[ \t\r\f\v]+", " ", raw).strip()


def _dom_to_markdown(root: Tag | BeautifulSoup) -> str:
    """Convert cleaned DOM into structured Markdown without duplicating nested block text."""
    lines: list[str] = []
    handled_ids: set[int] = set()
    block_tags = ("h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "li", "tr", "p")

    def _ancestor_handled(tag: Tag) -> bool:
        return any(id(parent) in handled_ids for parent in tag.parents)

    container = root.body if isinstance(root, BeautifulSoup) and root.body is not None else root
    for tag in container.find_all(block_tags):
        if _ancestor_handled(tag):
            continue
        name = (tag.name or "").lower()
        if name in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            txt = _render_block_text(tag)
            if txt:
                level = int(name[1])
                lines.append(f"{'#' * level} {txt}")
                handled_ids.add(id(tag))
        elif name == "pre":
            code_txt = tag.get_text("\n", strip=True)
            if code_txt:
                lines.append(f"```\n{code_txt}\n```")
                handled_ids.add(id(tag))
        elif name == "blockquote":
            txt = _render_block_text(tag)
            if txt:
                lines.append(f"> {txt}")
                handled_ids.add(id(tag))
        elif name == "li":
            txt = _render_block_text(tag)
            if txt:
                lines.append(f"- {txt}")
                handled_ids.add(id(tag))
        elif name == "tr":
            cells = [_render_block_text(c) for c in tag.find_all(["th", "td"], recursive=False)]
            cells = [c for c in cells if c]
            if cells:
                lines.append(" | ".join(cells))
                handled_ids.add(id(tag))
        elif name == "p":
            txt = _render_block_text(tag)
            if txt:
                lines.append(txt)
                handled_ids.add(id(tag))

    if not lines:
        fallback = container.get_text("\n", strip=True)
        return re.sub(r"\n{3,}", "\n\n", fallback).strip()

    # Preserve any standalone text nodes outside explicit block tags (e.g., bare <div> wrappers)
    extra_fragments: list[str] = []
    for node in container.descendants:
        if isinstance(node, NavigableString) and not isinstance(node, Comment):
            if any(id(parent) in handled_ids for parent in node.parents):
                continue
            txt = re.sub(r"[ \t\r\f\v]+", " ", str(node)).strip()
            if txt:
                extra_fragments.append(txt)

    if extra_fragments:
        joined_extra = " ".join(extra_fragments).strip()
        if joined_extra and joined_extra not in "\n\n".join(lines):
            lines.append(joined_extra)

    markdown = "\n\n".join(lines)
    return re.sub(r"\n{3,}", "\n\n", markdown).strip()


def sanitize_html(raw_html: str, *, content_type: str = "text/html") -> SanitizationReport:
    """Strip executable/noise DOM tags, hidden CSS nodes, HTML comments, and stealth Unicode."""
    raw_tokens_est = len(raw_html) // 4
    hidden_payloads: list[str] = []
    stripped_exec = 0
    stripped_comments = 0
    hidden_nodes = 0
    total_tags_stripped = 0
    total_cf_stripped = 0

    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type == "text/plain":
        cleaned_text, t_tags, t_cf = _strip_suspicious_unicode(raw_html, hidden_payloads)
        total_tags_stripped += t_tags
        total_cf_stripped += t_cf
        sanitized_markdown = re.sub(r"\n{3,}", "\n\n", cleaned_text).strip()
    else:
        soup = BeautifulSoup(raw_html, "lxml")

        for comment in list(soup.find_all(string=lambda s: isinstance(s, Comment))):
            stripped_comments += 1
            raw_comment = str(comment).strip()
            if raw_comment:
                c_clean, c_tags, c_cf = _strip_suspicious_unicode(raw_comment, hidden_payloads)
                total_tags_stripped += c_tags
                total_cf_stripped += c_cf
                if c_clean:
                    hidden_payloads.append(c_clean)
            comment.extract()

        for tag in list(soup.find_all(EXECUTABLE_AND_NOISE_TAGS)):
            if tag.attrs is None:
                continue
            stripped_exec += 1
            tag.decompose()

        for tag in list(soup.find_all(_is_hidden_tag)):
            if tag.attrs is None:
                continue
            hidden_nodes += 1
            hidden_raw = tag.get_text(" ", strip=True)
            if hidden_raw:
                h_clean, h_tags, h_cf = _strip_suspicious_unicode(hidden_raw, hidden_payloads)
                total_tags_stripped += h_tags
                total_cf_stripped += h_cf
                if h_clean:
                    hidden_payloads.append(h_clean)
            tag.decompose()

        raw_markdown = _dom_to_markdown(soup)
        cleaned_md, md_tags, md_cf = _strip_suspicious_unicode(raw_markdown, hidden_payloads)
        total_tags_stripped += md_tags
        total_cf_stripped += md_cf
        cleaned_lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned_md.splitlines()]
        sanitized_markdown = re.sub(r"\n{3,}", "\n\n", "\n".join(cleaned_lines)).strip()

    sanitized_tokens_est = len(sanitized_markdown) // 4
    tokens_saved = max(0, raw_tokens_est - sanitized_tokens_est)
    if raw_tokens_est > 0:
        reduction_pct = round((tokens_saved / raw_tokens_est) * 100.0, 2)
    else:
        reduction_pct = 0.0

    return SanitizationReport(
        raw_tokens_est=raw_tokens_est,
        sanitized_tokens_est=sanitized_tokens_est,
        tokens_saved=tokens_saved,
        reduction_pct=min(100.0, max(0.0, reduction_pct)),
        stripped_executable_tags=stripped_exec,
        stripped_comments=stripped_comments,
        hidden_nodes_stripped=hidden_nodes,
        unicode_cf_stripped=total_cf_stripped,
        unicode_tags_stripped=total_tags_stripped,
        unicode_smuggling_stripped=total_tags_stripped + total_cf_stripped,
        sanitized_markdown=sanitized_markdown,
        extracted_hidden_payloads=hidden_payloads,
    )
