from pathlib import Path
from typing import Any

import numpy as np

# Optional dependencies with graceful fallbacks
try:
    import matplotlib.pyplot as plt
    import seaborn as sns

    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
    plt = None  # type: ignore[assignment]
    sns = None  # type: ignore[assignment]

try:
    import torch
    import torch.nn.functional as F
    from torch_geometric.data import Data
    from torch_geometric.loader import DataLoader
    from torch_geometric.nn import GCNConv

    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False
    torch = None  # type: ignore[assignment]
    F = None  # type: ignore[assignment]
    Data = None  # type: ignore[assignment]
    DataLoader = None  # type: ignore[assignment]
    GCNConv = None  # type: ignore[assignment]

try:
    from sklearn.metrics import (
        auc,
        classification_report,
        confusion_matrix,
        precision_recall_curve,
        roc_curve,
    )

    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False
    auc = None  # type: ignore[assignment]
    classification_report = None  # type: ignore[assignment]
    confusion_matrix = None  # type: ignore[assignment]
    precision_recall_curve = None  # type: ignore[assignment]
    roc_curve = None  # type: ignore[assignment]

from ..shared.output import output_manager

# Check if all required dependencies are available
if not (TORCH_AVAILABLE and SKLEARN_AVAILABLE):
    raise ImportError(
        "Missing required dependencies for ML training. "
        "Install with: pip install torch torch-geometric scikit-learn"
    )
from .processing import TOTAL_FEATURES, sbom_to_graph_data

# Directory containing enriched SBOM files
TRAIN_ENRICHED_DIR = Path("scanned_sboms")
OUTPUT_DIR = output_manager.dirs["models"]

# Collect all *_enriched files
sbom_files = list(TRAIN_ENRICHED_DIR.glob("*_enriched"))
print(f"Found {len(sbom_files)} enriched SBOM files.")

graph_data_list: list[Data] = []
for sbom_file in sbom_files:
    data = sbom_to_graph_data(sbom_file)
    if data is not None:
        graph_data_list.append(data)
    else:
        print(f"Skipped {sbom_file} (could not convert to graph data)")

print(f"Loaded {len(graph_data_list)} graphs.")

if not graph_data_list:
    print("No graph data loaded. Check your SBOM files.")
    exit(1)

# Split data into train, validation, and test sets (70-15-15 split)
train_size = int(0.7 * len(graph_data_list))
val_size = int(0.15 * len(graph_data_list))
test_size = len(graph_data_list) - train_size - val_size

# Create indices for train/val/test split
indices = list(range(len(graph_data_list)))
np.random.shuffle(indices)
train_indices = indices[:train_size]
val_indices = indices[train_size : train_size + val_size]
test_indices = indices[train_size + val_size :]

# Create data loaders
train_loader = DataLoader([graph_data_list[i] for i in train_indices], batch_size=4, shuffle=True)
val_loader = DataLoader([graph_data_list[i] for i in val_indices], batch_size=4, shuffle=False)
test_loader = DataLoader([graph_data_list[i] for i in test_indices], batch_size=4, shuffle=False)


class VulnerabilityGCN(torch.nn.Module):
    def __init__(
        self,
        in_channels: int,
        hidden_channels: int,
        out_channels: int,
        dropout: float = 0.5,
    ):
        super().__init__()
        self.conv1 = GCNConv(in_channels, hidden_channels)
        self.conv2 = GCNConv(hidden_channels, hidden_channels)
        self.conv3 = GCNConv(hidden_channels, out_channels)
        self.dropout = dropout

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = F.dropout(x, p=self.dropout, training=self.training)
        x = self.conv2(x, edge_index)
        x = F.relu(x)
        x = F.dropout(x, p=self.dropout, training=self.training)
        x = self.conv3(x, edge_index)
        return x


# Model, optimizer, loss
model = VulnerabilityGCN(in_channels=TOTAL_FEATURES, hidden_channels=64, out_channels=2)
optimizer = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)
criterion = torch.nn.CrossEntropyLoss()


def train() -> tuple[Any, Any, Any, Any]:
    model.train()
    total_loss = 0
    all_preds: list[int] = []
    all_labels: list[int] = []

    for batch in train_loader:
        optimizer.zero_grad()
        out = model(batch.x, batch.edge_index)
        loss = criterion(out, batch.y)
        loss.backward()
        optimizer.step()
        total_loss += loss.item()

        pred = out.argmax(dim=1)
        all_preds.extend(pred.cpu().numpy().tolist())
        all_labels.extend(batch.y.cpu().numpy().tolist())

    # Calculate metrics
    accuracy = np.mean(np.array(all_preds) == np.array(all_labels))
    conf_matrix = confusion_matrix(all_labels, all_preds) if confusion_matrix else None
    report = (
        classification_report(all_labels, all_preds, output_dict=True)
        if classification_report
        else {}
    )

    return total_loss / len(train_loader), accuracy, conf_matrix, report


def validate() -> tuple[Any, Any, Any, Any]:
    model.eval()
    total_loss = 0
    all_preds: list[int] = []
    all_labels: list[int] = []

    with torch.no_grad():
        for batch in val_loader:
            out = model(batch.x, batch.edge_index)
            loss = criterion(out, batch.y)
            total_loss += loss.item()

            pred = out.argmax(dim=1)
            all_preds.extend(pred.cpu().numpy().tolist())
            all_labels.extend(batch.y.cpu().numpy().tolist())

    # Calculate metrics
    accuracy = np.mean(np.array(all_preds) == np.array(all_labels))
    conf_matrix = confusion_matrix(all_labels, all_preds) if confusion_matrix else None
    report = (
        classification_report(all_labels, all_preds, output_dict=True)
        if classification_report
        else {}
    )

    return total_loss / len(val_loader), accuracy, conf_matrix, report


def plot_metrics(
    train_losses: list[float],
    val_losses: list[float],
    train_accs: list[float],
    val_accs: list[float],
) -> None:
    plt.figure(figsize=(12, 5))

    # Plot losses
    plt.subplot(1, 2, 1)
    plt.plot(train_losses, label="Train Loss")
    plt.plot(val_losses, label="Validation Loss")
    plt.xlabel("Epoch")
    plt.ylabel("Loss")
    plt.legend()
    plt.title("Training and Validation Loss")

    # Plot accuracies
    plt.subplot(1, 2, 2)
    plt.plot(train_accs, label="Train Accuracy")
    plt.plot(val_accs, label="Validation Accuracy")
    plt.xlabel("Epoch")
    plt.ylabel("Accuracy")
    plt.legend()
    plt.title("Training and Validation Accuracy")

    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / "training_metrics.png")
    plt.close()


def plot_confusion_matrix(conf_matrix: np.ndarray, title: str) -> None:
    plt.figure(figsize=(8, 6))
    plt.imshow(conf_matrix, interpolation="nearest", cmap="Blues")
    plt.title(title)
    plt.colorbar()
    plt.xlabel("Predicted")
    plt.ylabel("True")
    plt.savefig(OUTPUT_DIR / f"{title.lower().replace(' ', '_')}.png")
    plt.close()


def plot_enhanced_confusion_matrix(conf_matrix: np.ndarray, title: str) -> None:
    plt.figure(figsize=(10, 8))
    sns.heatmap(
        conf_matrix,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["No Vulnerability", "Vulnerability"],
        yticklabels=["No Vulnerability", "Vulnerability"],
    )
    plt.title(title)
    plt.xlabel("Predicted")
    plt.ylabel("True")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / f"{title.lower().replace(' ', '_')}_enhanced.png")
    plt.close()


def plot_roc_curve(y_true: np.ndarray, y_scores: np.ndarray, title: str) -> None:
    if not (roc_curve and auc and MATPLOTLIB_AVAILABLE):
        return
    fpr, tpr, _ = roc_curve(y_true, y_scores)
    roc_auc = auc(fpr, tpr)

    plt.figure(figsize=(8, 6))
    plt.plot(fpr, tpr, color="darkorange", lw=2, label=f"ROC curve (AUC = {roc_auc:.2f})")
    plt.plot([0, 1], [0, 1], color="navy", lw=2, linestyle="--")
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title(title)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / f"{title.lower().replace(' ', '_')}.png")
    plt.close()


def plot_precision_recall_curve(y_true: np.ndarray, y_scores: np.ndarray, title: str) -> None:
    if not (precision_recall_curve and auc and MATPLOTLIB_AVAILABLE):
        return
    precision, recall, _ = precision_recall_curve(y_true, y_scores)
    pr_auc = auc(recall, precision)

    plt.figure(figsize=(8, 6))
    plt.plot(recall, precision, color="blue", lw=2, label=f"PR curve (AUC = {pr_auc:.2f})")
    plt.xlabel("Recall")
    plt.ylabel("Precision")
    plt.title(title)
    plt.legend(loc="lower left")
    plt.tight_layout()
    plt.savefig(OUTPUT_DIR / f"{title.lower().replace(' ', '_')}.png")
    plt.close()


def test() -> tuple[Any, Any, Any, Any, Any, Any]:
    model.eval()
    total_loss = 0
    all_preds: list[int] = []
    all_labels: list[int] = []
    all_scores: list[float] = []

    with torch.no_grad():
        for batch in test_loader:
            out = model(batch.x, batch.edge_index)
            loss = criterion(out, batch.y)
            total_loss += loss.item()

            # Get probabilities for positive class
            scores = F.softmax(out, dim=1)[:, 1]
            pred = out.argmax(dim=1)

            all_preds.extend(pred.cpu().numpy().tolist())
            all_labels.extend(batch.y.cpu().numpy().tolist())
            all_scores.extend(scores.cpu().numpy().tolist())

    # Calculate metrics
    accuracy = np.mean(np.array(all_preds) == np.array(all_labels))
    conf_matrix = confusion_matrix(all_labels, all_preds) if confusion_matrix else None
    report = (
        classification_report(all_labels, all_preds, output_dict=True)
        if classification_report
        else {}
    )

    return (
        total_loss / len(test_loader),
        accuracy,
        conf_matrix,
        report,
        np.array(all_labels),
        np.array(all_scores),
    )


# Training loop with early stopping
train_losses: list[float] = []
val_losses: list[float] = []
train_accs: list[float] = []
val_accs: list[float] = []
best_val_loss = float("inf")
patience = 5
patience_counter = 0

# Initialize confusion matrices for plotting
train_conf_matrix = None
val_conf_matrix = None

# Ensure output directory exists
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

for epoch in range(1, 101):  # Increased max epochs
    train_loss, train_acc, train_conf_matrix, train_report = train()
    val_loss, val_acc, val_conf_matrix, val_report = validate()

    train_losses.append(train_loss)
    val_losses.append(val_loss)
    train_accs.append(train_acc)
    val_accs.append(val_acc)

    print(f"Epoch {epoch}:")
    print(f"Train - Loss: {train_loss:.4f}, Accuracy: {train_acc:.4f}")
    print(f"Validation - Loss: {val_loss:.4f}, Accuracy: {val_acc:.4f}")
    print("\nClassification Report (Validation):")
    print(val_report)

    # Early stopping
    if val_loss < best_val_loss:
        best_val_loss = val_loss
        patience_counter = 0
        # Save best model
        torch.save(model.state_dict(), "best_model.pt")
    else:
        patience_counter += 1
        if patience_counter >= patience:
            print(f"Early stopping triggered after {epoch} epochs")
            break

# Load best model and evaluate on test set
model.load_state_dict(torch.load("best_model.pt"))
test_loss, test_acc, test_conf_matrix, test_report, test_labels, test_scores = test()
print("\nFinal Test Results:")
print(f"Test - Loss: {test_loss:.4f}, Accuracy: {test_acc:.4f}")
print("\nClassification Report (Test):")
print(test_report)

# Plot metrics
plot_metrics(train_losses, val_losses, train_accs, val_accs)
if train_conf_matrix is not None:
    plot_confusion_matrix(train_conf_matrix, "Training Confusion Matrix")
if val_conf_matrix is not None:
    plot_confusion_matrix(val_conf_matrix, "Validation Confusion Matrix")
plot_enhanced_confusion_matrix(test_conf_matrix, "Test Confusion Matrix")
plot_roc_curve(test_labels, test_scores, "Test ROC Curve")
plot_precision_recall_curve(test_labels, test_scores, "Test Precision-Recall Curve")
