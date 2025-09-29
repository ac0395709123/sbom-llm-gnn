"""
Experimental legacy visualization command using D3 templates.

This restores a minimal working visualization path against current enriched
CycloneDX SBOMs by reusing legacy graph generators and D3 HTML templates.
"""

from pathlib import Path

from ..utils import get_click

click, CLICK_AVAILABLE = get_click()


@click.command(name="visualize")
@click.argument("sbom_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--layout",
    "-l",
    type=click.Choice(["force-directed", "hierarchical", "circular"]),
    default="force-directed",
    help="Visualization layout type",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    help="Output HTML path (default: outputs/visualizations/<name>.html)",
)
@click.option("--open-browser", is_flag=True, help="Open visualization in browser after creation")
@click.option(
    "--model",
    "-m",
    type=click.Path(path_type=Path),
    help="Path to trained GNN model file (e.g., out/models/best_model.pt)",
)
@click.option(
    "--with-gnn",
    is_flag=True,
    help="Overlay GNN predictions when a trained model is available (experimental)",
)
def visualize_command(
    sbom_path: Path,
    layout: str,
    output: Path | None,
    open_browser: bool,
    model: Path | None,
    with_gnn: bool,
) -> None:
    """Create an interactive D3 visualization from a CycloneDX SBOM (experimental)."""
    from ...shared.output import OutputManager
    from ...visualization import create_d3_visualization

    output_manager = OutputManager()

    # Compute default output path if not provided
    if output is None:
        output = output_manager.dirs["visualizations"] / f"{sbom_path.stem}_{layout}.html"

    try:
        gnn_predictions = None
        if with_gnn:
            # Best-effort: attempt to load model and compute predictions
            try:
                from ...ml.prediction import predict_sbom  # type: ignore

                # Common model locations
                candidate_models = []
                if model is not None:
                    candidate_models.append(model)
                candidate_models.extend(
                    [
                        Path("best_model.pt"),
                        output_manager.dirs["models"] / "best_model.pt",
                        Path("out/models/best_model.pt"),
                    ]
                )
                model_path = next((p for p in candidate_models if p.exists()), None)
                if model_path is None:
                    click.echo(
                        "⚠️  GNN model not found (checked: --model, best_model.pt, outputs/models/best_model.pt, out/models/best_model.pt). Skipping overlay."
                    )
                else:
                    preds = predict_sbom(sbom_path=sbom_path, model_path=model_path)
                    if isinstance(preds, dict) and preds:
                        gnn_predictions = preds
                        click.echo(
                            f"✓ Loaded GNN predictions from {model_path} (nodes: {len(preds)})"
                        )
                    else:
                        click.echo("⚠️  No GNN predictions produced. Skipping overlay.")
            except Exception as e:  # torch/pyg or runtime issues
                click.echo(f"⚠️  GNN overlay disabled: {e}")

        html_path = create_d3_visualization(
            sbom_path=sbom_path,
            output_path=output,
            layout_type=layout,
            gnn_predictions=gnn_predictions,
        )
        click.echo(f"✓ Visualization created: {html_path}")

        if open_browser:
            import webbrowser

            webbrowser.open(f"file://{html_path.absolute()}")
            click.echo("Opened visualization in browser")

    except Exception as e:
        click.echo(f"✗ Visualization failed: {e}", err=True)
        raise


