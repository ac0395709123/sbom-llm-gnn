"""
Modern CLI interface for SBOM toolkit using Click with organized command groups.
"""

import sys

from ..shared.logging import get_logger, setup_logging
from .utils import CLICK_AVAILABLE, get_click

click, _ = get_click()


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
@click.option("--quiet", "-q", is_flag=True, help="Enable quiet mode")
@click.option("--no-cache", is_flag=True, help="Disable caching globally")
@click.pass_context
def cli(ctx, verbose, quiet, no_cache):
    """SBOM Toolkit - Generate, scan, and analyze SBOMs with KG + LLM support."""
    # Ensure context object exists
    ctx.ensure_object(dict)

    # Store global flags in context for easy access by subcommands
    ctx.obj["global_flags"] = {"verbose": verbose, "quiet": quiet, "no_cache": no_cache}

    # Setup logging
    if quiet:
        log_level = "WARNING"
    elif verbose:
        log_level = "DEBUG"
    else:
        log_level = "INFO"

    setup_logging(log_level)
    ctx.obj["logger"] = get_logger()


# Import and register commands
if CLICK_AVAILABLE:
    # Core pipeline commands
    # Health & diagnostics commands
    # Maintenance commands
    # from .commands.cleanup import cleanup, status
    from .commands.generate import generate
    from .commands.kg_build import kg_build_command
    from .commands.kg_chat import mcp_chat_command
    from .commands.kg_summary import kg_summary_command
    from .commands.performance import test_kg_performance
    from .commands.pipeline import pipeline
    from .commands.scan import scan
    from .commands.visualize_legacy import visualize_command

    # from .commands.test import test, test_cache
    # Visualization commands
    # from .commands.visualize import unified_viz, visualize
    from .tools.health import check
    from .tools.tools import tools

    # Create command groups for better organization
    # @cli.group(name="core")
    # def core_group():
    #     """Core SBOM pipeline commands: generate, pipeline, scan."""
    #     pass

    @cli.group(name="intelligence")
    def intelligence_group():
        """AI analysis and KG operations: kg-build, mcp-chat, kg-summary."""
        pass

    # @cli.group(name="visualization")
    # def viz_group():
    #     """Visualization and reporting: visualize, unified-viz."""
    #     pass

    @cli.group(name="health")
    def health_group():
        """Health checks and diagnostics: check, tools."""
        pass

    @cli.group(name="testing")
    def testing_group():
        """Performance testing and evaluation: test-kg-performance."""
        pass

    # Register commands to groups
    # Core pipeline commands (also available at top level)
    cli.add_command(pipeline)  # type: ignore
    cli.add_command(generate)  # type: ignore
    cli.add_command(scan)  # type: ignore
    cli.add_command(visualize_command)  # type: ignore

    # core_group.add_command(pipeline)  # type: ignore
    # core_group.add_command(generate)  # type: ignore
    # core_group.add_command(scan)  # type: ignore

    # Intelligence & analysis
    intelligence_group.add_command(kg_build_command)  # type: ignore
    intelligence_group.add_command(mcp_chat_command)  # type: ignore
    intelligence_group.add_command(kg_summary_command)  # type: ignore

    # Visualization
    # viz_group.add_command(unified_viz)  # type: ignore
    # viz_group.add_command(visualize)  # type: ignore

    # Health & diagnostics
    health_group.add_command(check)  # type: ignore
    health_group.add_command(tools)  # type: ignore
    # health_group.add_command(status)  # type: ignore

    # Testing & performance
    testing_group.add_command(test_kg_performance)  # type: ignore
    # testing_group.add_command(test)  # type: ignore
    # testing_group.add_command(test_cache)  # type: ignore

    # Maintenance (no active commands)


def main():
    """Entry point for CLI."""
    if not CLICK_AVAILABLE:
        print("Error: Click is required for the CLI. Install with: pip install click")
        sys.exit(1)

    # When Click is available, call the CLI properly
    try:
        cli()
    except SystemExit:
        # Click may raise SystemExit, which is normal
        pass


if __name__ == "__main__":
    main()
