"""One output-path guard for every adapter writer (design 9.2).

Decides by FILESYSTEM IDENTITY, never by comparing path strings: the volume
this repository lives on is case-insensitive (``Firmware/`` and ``FIRMWARE/``
are ``firmware/``), and symlinks or ``..`` can also disguise a protected root.
A candidate path is first resolved with ``os.path.realpath`` (symlinks are
followed BEFORE ``..`` is applied, as the OS does), then to its nearest
existing ancestor, and that ancestor and each of its parents are compared by
``(st_dev, st_ino)`` with the repository root and with each forbidden root.
Writers must write the same ``resolved`` path they checked.

Pure stat calls; nothing here creates, writes or deletes anything.
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_ROOTS = ("firmware", "data", "ios")


def _identity(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def resolved(path) -> Path:
    """The path the OS will actually write: symlinks resolved BEFORE ``..``.

    ``os.path.abspath`` collapses ``link/..`` as text, but the OS follows
    ``link`` first (safety-gates-r2-path-guard-dotdot-symlink). Every writer
    must check AND write this resolved path.
    """
    return Path(os.path.realpath(Path(path).expanduser()))


def _nearest_existing(path: Path) -> Path:
    p = resolved(path)
    while not p.exists() and p != p.parent:
        p = p.parent
    return p


def is_within(path: Path, root: Path) -> bool:
    """True when ``path`` is ``root`` or lies below it (by inode identity)."""
    want = _identity(root)
    if want is None:
        return False
    cur = _nearest_existing(path)
    return any(_identity(a) == want for a in (cur, *cur.parents))


def forbidden_root(path: Path, *, repo_root: Path = REPO_ROOT,
                   roots: tuple[str, ...] = FORBIDDEN_ROOTS) -> str | None:
    """The protected root (``firmware``/``data``/``ios``) that ``path`` falls under, else None."""
    for name in roots:
        if is_within(path, repo_root / name):
            return name
    return None


def inside_repo(path: Path, *, repo_root: Path = REPO_ROOT) -> bool:
    return is_within(path, repo_root)
