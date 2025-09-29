"""
Archived CLI commands for the SBOM toolkit.

This module contains CLI commands that have been moved from active use but
preserved for future development or reference.

Note: Commands in this module are not actively maintained or tested.
"""

# Archive validation commands that need refactoring due to Docker dependency removal
# Archive completion command for future shell completion work
from .completion import completion
from .validate import validate_generation, validate_visualization

__all__ = [
    "validate_generation",
    "validate_visualization",
    "completion",
]
