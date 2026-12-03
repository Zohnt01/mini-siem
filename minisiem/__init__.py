"""Mini SIEM: log parsing, rule and anomaly detection, scoring and correlation."""

from .pipeline import analyze

__all__ = ["analyze"]
__version__ = "1.0.0"
