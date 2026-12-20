"""Path rules used for both task fixtures and the file tools."""

MAX_FILE_BYTES = 128 * 1024


def workspace_parts(path: str) -> list[str]:
    """Return ordinary POSIX components relative to the workspace root."""
    if not path or path.startswith("/") or "\x00" in path:
        raise ValueError("path must be relative to the workspace")
    parts = [part for part in path.split("/") if part not in {"", "."}]
    if not parts or ".." in parts:
        raise ValueError("path must name a file within the workspace")
    return parts
