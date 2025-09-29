"""
SBOM Toolkit - A comprehensive toolkit for Software Bill of Materials operations.

This toolkit provides functionality for:
- SBOM generation from various package managers and repositories
- Vulnerability scanning and security analysis
- Knowledge graph building and AI-powered analysis
- Interactive visualization of SBOM data
- Machine learning for vulnerability prediction
"""

# Pipeline operations (SBOM generation and scanning)
from .pipeline import (
    SBOMFilterProcessor,
    SBOMProcessor,
    VulnerabilityProcessor,
)
from .shared.exceptions import SBOMToolkitError

# Core models and exceptions (foundational)
from .shared.models import ProcessingConfig, RepositoryInfo, RepositoryMetadata

# Resource management
from .shared.output import OutputManager, output_manager

__version__ = "0.1.0"

__all__ = [
    # Core foundational types
    "ProcessingConfig",
    "RepositoryInfo",
    "RepositoryMetadata",
    "SBOMToolkitError",
    # Pipeline operations
    "SBOMProcessor",
    "SBOMFilterProcessor",
    "VulnerabilityProcessor",
    # Resource management
    "OutputManager",
    "output_manager",
]
