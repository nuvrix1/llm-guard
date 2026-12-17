"""Defensive content projection for LLM ingestion."""

from .models import FileRecord, Finding, ScanConfig, Verdict

__all__ = ["FileRecord", "Finding", "ScanConfig", "Verdict"]
__version__ = "1.2.2"
