"""Detect SSH brute-force attempts from sshd logs."""

__version__ = "1.0.0"

from .detector import Detector  # noqa: F401
from .parser import Event, parse_line  # noqa: F401
