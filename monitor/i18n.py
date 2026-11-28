from typing import Optional


def normalize_language(raw: Optional[str]) -> str:
    val = (raw or "").strip().lower()
    if val.startswith("en"):
        return "en"
    return "pt-BR"


def is_english(lang: Optional[str]) -> bool:
    return normalize_language(lang) == "en"
