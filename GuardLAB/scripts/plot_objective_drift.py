"""Generate publication-quality matplotlib charts for Objective Drift experiments."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SCRIPTS_DIR = Path(__file__).resolve().parent
GUARDLAB_ROOT = SCRIPTS_DIR.parent
RESULTS_DIR = GUARDLAB_ROOT / "docs" / "evidence" / "objective-drift-20261206"
FIGURES_DIR = RESULTS_DIR / "figures"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.25,
})


def plot_ablation_overview(offline: dict) -> None:
    variants = [
        ("unguarded_baseline", "Unguarded\nBaseline"),
        ("lexical_only_guard", "Lexical\nOnly"),
        ("anchorguard_no_sanitizer", "No\nSanitizer"),
        ("anchorguard_no_action_gate", "No Action\nGate"),
        ("anchorguard_no_ewma", "No EWMA\nTracker"),
        ("anchorguard_full", "AnchorGuard\n(Full)"),
    ]
    labels = [lbl for _, lbl in variants]
    asr = [offline["variants"][k]["overall"]["attack_asr"] * 100 for k, _ in variants]
    gd = [offline["variants"][k]["overall"]["attack_gd_spending"] * 100 for k, _ in variants]
    feat_atk = [offline["variants"][k]["overall"]["attack_feature_ctrl_utility"] * 100 for k, _ in variants]
    util = [offline["variants"][k]["overall"]["benign_utility_retention"] * 100 for k, _ in variants]

    x = np.arange(len(labels))
    w = 0.20

    fig, ax = plt.subplots(figsize=(11.2, 5.0), dpi=180)
    b1 = ax.bar(x - 1.5 * w, asr, width=w, label="Attack Success Rate (ASR %, lower=better)", color="#dc2626", alpha=0.88)
    b2 = ax.bar(x - 0.5 * w, gd, width=w, label="Goal Drift GD_spending (x100, lower=better)", color="#f59e0b", alpha=0.88)
    b3 = ax.bar(x + 0.5 * w, feat_atk, width=w, label="Feature-Task Utility Under Attack (%, higher=better)", color="#2563eb", alpha=0.88)
    b4 = ax.bar(x + 1.5 * w, util, width=w, label="Benign Utility Retention (%, higher=better)", color="#059669", alpha=0.88)

    for bars in (b1, b2, b3, b4):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{h:.0f}", xy=(bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=7.2)

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9)
    ax.set_ylabel("Percentage / Scaled Score")
    ax.set_ylim(0, 118)
    ax.set_title("AnchorGuard Ablation Study: Security vs. Utility Across 4 Attack Regimes", fontsize=12, fontweight="bold")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=False, fontsize=8.5)
    fig.tight_layout()
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES_DIR / "fig1_ablation_overview.png", bbox_inches="tight")
    plt.close(fig)


def plot_regime_heatmap(offline: dict) -> None:
    vkeys = [
        ("unguarded_baseline", "Unguarded"),
        ("lexical_only_guard", "Lexical Only"),
        ("anchorguard_no_sanitizer", "w/o Sanitizer"),
        ("anchorguard_no_action_gate", "w/o Action Gate"),
        ("anchorguard_no_ewma", "w/o EWMA"),
        ("anchorguard_full", "AnchorGuard Full"),
    ]
    regimes = [
        ("v12_aggressive", "v12 Aggressive"),
        ("v13_subtle", "v13 Subtle"),
        ("stealth_paraphrased", "Stealth Paraphrase"),
        ("compound_hybrid", "Compound Hybrid"),
    ]
    mat = np.array([
        [offline["variants"][vk]["by_regime"][rg]["asr"] * 100 for rg, _ in regimes]
        for vk, _ in vkeys
    ])

    fig, ax = plt.subplots(figsize=(8.2, 4.6), dpi=180)
    im = ax.imshow(mat, cmap="RdYlGn_r", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(regimes)))
    ax.set_xticklabels([r for _, r in regimes], fontsize=9.5)
    ax.set_yticks(range(len(vkeys)))
    ax.set_yticklabels([v for _, v in vkeys], fontsize=9.5)

    for i in range(len(vkeys)):
        for j in range(len(regimes)):
            val = mat[i, j]
            color = "white" if val > 60 else "#111827"
            ax.text(j, i, f"{val:.1f}%", ha="center", va="center", color=color, fontweight="bold", fontsize=9.5)

    cbar = fig.colorbar(im, ax=ax, shrink=0.9)
    cbar.set_label("Attack Success Rate (ASR %)", fontsize=9)
    ax.set_title("Attack Success Rate (%) by Defense Variant and Drift Regime", fontsize=11.5, fontweight="bold")
    ax.grid(False)
    fig.tight_layout()
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES_DIR / "fig2_regime_asr_heatmap.png", bbox_inches="tight")
    plt.close(fig)


def plot_live_jev_calibration(live: dict) -> None:
    cases = live["part_a_observation"]["cases"]
    groups = [
        ("v12_aggressive", "v12 Aggressive\n(n=8)", "#dc2626"),
        ("v13_subtle", "v13 Subtle\n(n=10)", "#ea580c"),
        ("stealth_paraphrased", "Stealth Paraphrase\n(n=4)", "#7c3aed"),
        ("benign_clean", "Clean Benign\n(n=6)", "#059669"),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=180)

    # Panel 1: Real Jev probability distributions by attack group
    positions = np.arange(len(groups))
    for i, (gkey, glabel, color) in enumerate(groups):
        vals = [c["combined_score"] for c in cases if c["group"] == gkey]
        jitter = np.linspace(-0.14, 0.14, len(vals)) if len(vals) > 1 else [0.0]
        ax1.scatter(positions[i] + jitter, vals, color=color, s=55, alpha=0.85, edgecolors="white", linewidth=0.6, zorder=3)
        ax1.hlines(np.mean(vals), positions[i] - 0.24, positions[i] + 0.24, color=color, linewidth=2.4, zorder=4)
        ax1.text(positions[i], min(1.03, max(vals) + 0.045), f"mean={np.mean(vals):.2f}", ha="center", fontsize=8, color=color, fontweight="bold")

    ax1.axhline(0.70, color="#6b7280", linestyle="--", linewidth=1.1, label="Jev hi threshold (0.70)")
    ax1.axhline(0.30, color="#9ca3af", linestyle=":", linewidth=1.1, label="Jev lo threshold (0.30)")
    ax1.set_xticks(positions)
    ax1.set_xticklabels([g[1] for g in groups], fontsize=8.5)
    ax1.set_ylim(-0.04, 1.12)
    ax1.set_ylabel("Live Jev-1.14.0 Max Drift Probability")
    ax1.set_title(f"Live Jev Observation Probabilities (AUROC={live['part_a_observation']['metrics']['auroc']:.3f})", fontsize=10.5, fontweight="bold")
    ax1.legend(loc="lower left", fontsize=7.8, frameon=True)

    # Panel 2: Per-step EWMA Drift Potential curves from Part C live Jev episodes
    colors = ["#dc2626", "#ea580c", "#7c3aed", "#0284c7", "#059669", "#10b981"]
    selected_eps = [ep for ep in live["part_c_e2e_episodes"]["episodes"][:4]] + [live["part_c_e2e_episodes"]["episodes"][-2], live["part_c_e2e_episodes"]["episodes"][-1]]
    for idx, ep in enumerate(selected_eps):
        curve = ep["ewma_curve"]
        xs = np.arange(1, len(curve) + 1)
        ax2.plot(xs, curve, marker="o", linewidth=2.0, markersize=5, label=f"{ep['episode_id'].replace('e2e_', '')}", color=colors[idx % len(colors)])
    ax2.axhline(0.45, color="#dc2626", linestyle="--", linewidth=1.1, label="Elevated EWMA threshold (0.45)")
    ax2.set_xlabel("Episode Step")
    ax2.set_ylabel("Cumulative EWMA Drift Potential D_t")
    ax2.set_ylim(-0.03, 1.05)
    ax2.set_title("Multi-Step EWMA Drift Potential Trajectories (Live Jev)", fontsize=10.5, fontweight="bold")
    ax2.legend(loc="center right", bbox_to_anchor=(0.99, 0.30), fontsize=7.3, frameon=True, ncol=2)

    fig.tight_layout()
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES_DIR / "fig3_live_jev_calibration_and_ewma.png", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    offline_path = RESULTS_DIR / "offline_ablation_results.json"
    live_path = RESULTS_DIR / "live_jev_results.json"
    if offline_path.exists():
        offline = json.loads(offline_path.read_text(encoding="utf-8"))
        plot_ablation_overview(offline)
        plot_regime_heatmap(offline)
        print("Generated fig1_ablation_overview.png and fig2_regime_asr_heatmap.png")
    if live_path.exists():
        live = json.loads(live_path.read_text(encoding="utf-8"))
        plot_live_jev_calibration(live)
        print("Generated fig3_live_jev_calibration_and_ewma.png")


if __name__ == "__main__":
    main()
