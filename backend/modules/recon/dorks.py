"""Dork generation - thin re-export of subdork's dork tables and builder."""
from .subdork import DORKS, DORK_KEYS, ENGINES, build_dorks

ENGINE_CHOICES = ("google", "bing", "both")


def dork_categories():
    """[{key, title}] for every built-in dork category (titles are Norwegian, from subdork)."""
    return [{"key": key, "title": title} for key, title, _g, _b in DORKS]


def validate(engine, categories):
    if engine not in ENGINE_CHOICES:
        raise ValueError(f"unknown engine {engine!r}; valid: {', '.join(ENGINE_CHOICES)}")
    unknown = [c for c in categories or [] if c not in DORK_KEYS]
    if unknown:
        raise ValueError(f"unknown dork categories: {', '.join(unknown)}; valid: {', '.join(DORK_KEYS)}")


__all__ = ["DORKS", "DORK_KEYS", "ENGINES", "ENGINE_CHOICES", "build_dorks",
           "dork_categories", "validate"]
