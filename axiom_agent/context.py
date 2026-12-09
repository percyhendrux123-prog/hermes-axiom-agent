"""Bounded context and optional, owner-authored additions."""
from pathlib import Path

from . import files
from .enforce.common import any_enforce
from .doctrine import COMPACT_CAP, FULL_CAP, FOOTER, Doctrine, article_state, compact_context, live_refusals


OWNER_CAP = 800


def capped(text: str, cap: int, note: str) -> str:
    if len(text) <= cap:
        return text
    return text[:cap - len(note)] + note


def owner_additions(home: Path, cap: int | None = None) -> str:
    # Neither the axiom-agent folder nor the file may be a symbolic link; HERMES_HOME itself may be.
    root = folder = None
    try:
        root = files.open_dir(home, follow=True)
        folder = files.open_dir('axiom-agent', root)
        text = files.read_text(folder, 'doctrine.local.md', cap)
    except FileNotFoundError:
        return ''
    except (OSError, UnicodeError, ValueError):
        return '\n[Owner additions unavailable: unreadable file.]'
    finally:
        files.close(folder)
        files.close(root)
    if not text:
        return ''
    text = '\nOwner additions:\n' + text
    return capped(text, cap, '\n[Owner additions truncated.]') if cap is not None else text


def build_context(doctrine: Doctrine, active: set[str], home: Path, form: str, builtin=None) -> str:
    refused = live_refusals(home) if any_enforce(builtin) else set()
    if form == 'full':
        states = '\n'.join(f'{article.number}: {article_state(article, active, builtin, refused)}'
                           for article in doctrine.articles)
        base = doctrine.text + '\nInstall state:\n' + states + '\n' + FOOTER
        cap = FULL_CAP
    else:
        base, cap = compact_context(doctrine, active, builtin, refused), COMPACT_CAP
    base = capped(base, cap, '\n[Doctrine truncated; /doctrine show for full text.]')
    return base + owner_additions(home, cap=OWNER_CAP)
