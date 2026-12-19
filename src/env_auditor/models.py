from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal

Severity = Literal["error", "warning", "info"]


class DiagnosticCode(str, Enum):
    """Stable identifiers for scan omissions.

    Values are part of the machine-readable contract and must not be renamed
    without a schema version change.
    """

    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    LINE_TOO_LONG = "LINE_TOO_LONG"
    FILE_UNREADABLE = "FILE_UNREADABLE"
    FILE_INVALID_ENCODING = "FILE_INVALID_ENCODING"
    TRAVERSAL_ERROR = "TRAVERSAL_ERROR"
    INPUT_PATH_INVALID = "INPUT_PATH_INVALID"
    GITIGNORE_TOO_LARGE = "GITIGNORE_TOO_LARGE"


@dataclass(frozen=True)
class ScanDiagnostic:
    """A supported file or line that the scanner could not inspect."""

    code: DiagnosticCode
    severity: Severity
    path: str
    line: int | None
    message: str
