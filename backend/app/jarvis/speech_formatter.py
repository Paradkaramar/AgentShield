"""backend/app/jarvis/speech_formatter.py
Stage 24 Natural Speech Formatting & Sentence Segmentation.
Removes markdown syntax, code blocks, URLs, and symbols so TTS sounds natural
without robotic repetition or reading formatting artifacts aloud.
"""

import re
from typing import List


_CODE_BLOCK_RE = re.compile(r"```[\s\S]*?```", re.MULTILINE)
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_URL_RE = re.compile(r"https?://\S+")
_MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_HEADING_OR_BULLET_RE = re.compile(r"(?m)^\s*(?:#{1,6}|[-*+>]|\d+\.)\s+")
_EMPHASIS_RE = re.compile(r"[*_~]+")


def format_text_for_natural_speech(text: str) -> str:
    """Converts assistant markdown output into clean, natural spoken prose."""
    if not text or not text.strip():
        return ""

    cleaned = _CODE_BLOCK_RE.sub(" I have included the code details on your screen. ", text)
    cleaned = _MARKDOWN_LINK_RE.sub(r"\1", cleaned)
    cleaned = _INLINE_CODE_RE.sub(r"\1", cleaned)
    cleaned = _URL_RE.sub("link", cleaned)
    cleaned = _HEADING_OR_BULLET_RE.sub("", cleaned)
    cleaned = _EMPHASIS_RE.sub("", cleaned)
    cleaned = cleaned.replace("|", ", ")
    # Collapse excess whitespace while preserving sentence punctuation
    cleaned = re.sub(r"\s*\n+\s*", ". ", cleaned)
    cleaned = re.sub(r"\.\s*\.", ".", cleaned)
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    return cleaned


def segment_speech_sentences(text: str, max_chars: int = 240) -> List[str]:
    """Splits natural speech text into conversational sentence chunks."""
    clean = format_text_for_natural_speech(text)
    if not clean:
        return []
    raw_parts = re.split(r"(?<=[.!?।])\s+", clean)
    segments: List[str] = []
    buf = ""
    for part in raw_parts:
        p = part.strip()
        if not p:
            continue
        if len(buf) + len(p) + 1 <= max_chars:
            buf = f"{buf} {p}".strip()
        else:
            if buf:
                segments.append(buf)
            buf = p
    if buf:
        segments.append(buf)
    return segments
