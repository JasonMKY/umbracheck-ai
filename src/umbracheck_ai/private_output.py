"""Publish complete local evidence files without replacing existing paths."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import IO


@contextmanager
def private_output(destination: Path) -> Iterator[IO[str]]:
    """Stage in the destination directory, then publish with an exclusive hard link.

    The temporary file is created with owner-only permissions on POSIX. Windows
    privacy depends on the ACL of the operator-approved destination directory.
    A filesystem without hard-link support fails closed rather than overwriting
    an existing destination or exposing a partially written report.
    """
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    temporary = NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=destination.parent,
        prefix=".umbracheck-",
        suffix=".tmp",
        delete=False,
    )
    staged = Path(temporary.name)
    try:
        with temporary as out:
            yield out.file
            out.flush()
            os.fsync(out.fileno())
        os.link(staged, destination)
    finally:
        staged.unlink(missing_ok=True)
