"""Path confinement for the mapper.

All reads are resolved below an explicit root. Output locations are checked
against a short list of protected system prefixes so a report never lands in
an operating system directory.
"""

from __future__ import annotations

import os

PROTECTED_PREFIXES = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/run",
    "/var/lib",
    "/var/log",
)


class PathError(Exception):
    """Raised for an unsafe path or unusable root."""


class Root:
    """A filesystem tree that all evidence reads must stay inside."""

    def __init__(self, path):
        self.given = os.path.abspath(os.path.expanduser(path))
        self.real = os.path.realpath(self.given)
        if not os.path.isdir(self.real):
            raise PathError("root is not a directory: " + self.given)

    def resolve(self, relative):
        candidate = os.path.realpath(os.path.join(self.real, relative.lstrip("/")))
        try:
            inside = os.path.commonpath([self.real, candidate]) == self.real
        except ValueError:
            inside = False
        return candidate if inside else None

    def read_text(self, relative, limit=262144):
        """Return (text, exact_source_path); text is None when unreadable."""
        path = self.resolve(relative)
        if path is None:
            return None, None
        if not os.path.isfile(path):
            return None, path
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                return handle.read(limit), path
        except OSError:
            return None, path


def resolve_output_dir(path):
    real = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    if not os.path.isdir(real):
        raise PathError("output directory is not a directory: " + path)
    for prefix in PROTECTED_PREFIXES:
        if real == prefix or real.startswith(prefix + os.sep):
            raise PathError("refusing to write under protected system path: " + prefix)
    return real
