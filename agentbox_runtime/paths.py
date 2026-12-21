"""Path rules used for both task fixtures and the file tools."""

# One shared byte limit applies to seeded text and the worker's read and write tools.
MAX_FILE_BYTES = 128 * 1024


def workspace_parts(path: str) -> list[str]:
    """Return ordinary POSIX components relative to the workspace root."""
    # Require a relative name the Linux worker can pass to its file APIs.
    if not path or path.startswith("/") or "\x00" in path:
        raise ValueError("path must be relative to the workspace")
    components = path.split("/")
    # The last component must name a file, and no component may refer to a parent directory.
    if components[-1] in {"", "."} or ".." in components:
        raise ValueError("path must name a file within the workspace")
    # Collapse harmless separators and dot components. The worker checks actual directories.
    return [part for part in components if part not in {"", "."}]
