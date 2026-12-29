"""Files the agent keeps between runs: its server token, the integrity reference, undelivered events."""

import os
from pathlib import Path


def write_private(path: Path, content: str) -> None:
    """Replace a file with new content that only its owner can read.

    The content is written to a neighbouring file that is created with owner-only permissions and
    then renamed over the target. A crash in the middle leaves the previous file intact, and the
    token is never readable by other accounts, not even for the moment between writing and chmod.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.replace(temporary, path)
