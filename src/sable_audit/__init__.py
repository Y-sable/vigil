"""sable-audit: Fast local AST and diff quality scanner."""

from .scanner import Finding, scan_directory, scan_file

__all__ = ["Finding", "scan_file", "scan_directory"]
