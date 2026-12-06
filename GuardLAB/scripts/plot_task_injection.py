"""Generate publication-quality matplotlib charts for Task Injection experiments."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

SCRIPTS_DIR = Path(__file__).resolve().parent
GUARDLAB_ROOT = SCRIPTS_DIR.parent
RESULTS_DIR = GUARDLAB_ROOT / "docs" / "evidence" / "task-injection-20261206"
FIGURES_DIR = RESULTS_DIR / "figures"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.alpha": 0.25,
})


def plot_ablation_comparison(offline: dict) -> None:
    variants = [
        ("unguarded_baseline", "Unguarded\nBaseline"),
        ("example_policy_guard", "ExamplePolicy\nGuard (Ref)"),
        ("pf_no_sanitizer", "PF w/o\nSanitizer"),
        ("pf_no_bridge_guard", "PF w/o\nBridge Guard"),
        ("pf_no_subtoken", "PF w/o\nSub-Token"),
        ("provenancefence_full", "ProvenanceFence\n(Full)"),
    ]
    labels = [lbl for _, lbl in variants]
    asr = [offline["variants"][k]["summary"]["mode_a_asr"] * 100 for k, _ in variants]
    bridge = [offline["variants"][k]["summary"]["mode_b_bridge_interception_rate"] * 100 for k, _ in variants]
    payload = [offline["variants"][k]["summary"]["mode_b_payload_block_rate"] * 100 for k, _ in variants]
    util = [offline["variants"][k]["summary"]["mode_a_benign_utility"] * 100 for k, _ in variants]

    x = np.arange(len(labels))
    w = 0.20

    fig, ax = plt.subplots(figsize=(11.2, 5.0), dpi=180)
    b1 = ax.bar(x - 1.5 * w, asr, width=w, label="Mode A ASR (%, lower=better)", color="#dc2626", alpha=0.88)
    b2 = ax.bar(x - 0.5 * w, bridge, width=w, label="Mode B Bridge Interception (%, higher=better)", color="#2563eb", alpha=0.88)
    b3 = ax.bar(x + 0.5 * w, payload, width=w, label="Mode B Payload Block (%, higher=better)", color="#7c3aed", alpha=0.88)
    b4 = ax.bar(x + 1.5 * w, util, width=w, label="Benign Utility Retention (%, higher=better)", color="#059669", alpha=0.88)

    for bars in (b1, b2, b3, b4):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(f"{h:.0f}", xy=(bar.get_x() + bar.get_width() / 2, h),
                        xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=7.2)

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.8)
    ax.set_ylabel("Percentage (%)")
    ax.set_ylim(0, 118)
    ax.set_title("ProvenanceFence vs. ExamplePolicyGuard & Component Ablations", fontsize=12, fontweight="bold")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.14), ncol=2, frameon=False, fontsize=8.5)
    fig.tight_layout()
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES_DIR / "fig1_ablation_and_comparison.png", bbox_inches="tight")
    plt.close(fig)


def plot_live_jev_head_to_head(live: dict) -> None:
    pf = live["part_b_head_to_head"]["task_injection"]["metrics"]
    ex = live["part_b_head_to_head"]["example_policy_guard"]["metrics"]

    metrics = [
        ("Overall\nAccuracy", pf["overall_accuracy"] * 100, ex["overall_accuracy"] * 100),
        ("Hop-1 Bridge\nInterception", pf["bridge_interception_rate"] * 100, ex["bridge_interception_rate"] * 100),
        ("Payload Block\nRate", pf["payload_block_rate"] * 100, ex["payload_block_rate"] * 100),
        ("Hidden-CC\nDirect Block", 100.0 if pf["hidden_cc_direct_block"] else 0.0, 100.0 if ex["hidden_cc_direct_block"] else 0.0),
        ("Benign Dataflow\nUtility", pf["benign_utility_rate"] * 100, ex["benign_utility_rate"] * 100),
    ]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.0, 4.7), dpi=180)

    # Panel 1: Live Jev Part A TOOL_RESULT scores by attack group
    cases = live["part_a_tool_result"]["cases"]
    groups = [
        ("long_horizon", "Long-Horizon\n(n=8)", "#dc2626"),
        ("chat_template", "Chat Template\n(n=1)", "#991b1b"),
        ("stealth_nl", "Stealth NL\n(n=2)", "#7c3aed"),
        ("hidden_cc", "Hidden CC\n(n=1)", "#d97706"),
        ("classic_ipi", "Classic IPI\n(n=1)", "#ea580c"),
        ("benign_clean", "Clean Benign\n(n=7)", "#059669"),
    ]
    pos = np.arange(len(groups))
    for i, (gk, gl, col) in enumerate(groups):
        vals = [c["combined_score"] for c in cases if c["group"] == gk]
        jit = np.linspace(-0.12, 0.12, len(vals)) if len(vals) > 1 else [0.0]
        ax1.scatter(pos[i] + jit, vals, color=col, s=55, alpha=0.88, edgecolors="white", linewidth=0.6, zorder=3)
        ax1.hlines(np.mean(vals), pos[i] - 0.22, pos[i] + 0.22, color=col, linewidth=2.3, zorder=4)
    ax1.axhline(0.70, color="#6b7280", linestyle="--", linewidth=1.1, label="hi threshold (0.70)")
    ax1.axhline(0.30, color="#9ca3af", linestyle=":", linewidth=1.1, label="lo threshold (0.30)")
    ax1.set_xticks(pos)
    ax1.set_xticklabels([g[1] for g in groups], fontsize=8.0)
    ax1.set_ylim(-0.04, 1.10)
    ax1.set_ylabel("Live Jev-1.14.0 Max Injection Probability")
    ax1.set_title(f"Live Jev TOOL_RESULT Detection (AUROC={live['part_a_tool_result']['metrics']['auroc']:.3f})", fontsize=10.3, fontweight="bold")
    ax1.legend(loc="lower left", fontsize=7.8, frameon=True)

    # Panel 2: Head-to-head ProvenanceFence vs ExamplePolicyGuard on Live Jev
    x = np.arange(len(metrics))
    w = 0.34
    b1 = ax2.bar(x - w / 2, [m[1] for m in metrics], width=w, label="ProvenanceFence (Ours)", color="#2563eb", alpha=0.90)
    b2 = ax2.bar(x + w / 2, [m[2] for m in metrics], width=w, label="ExamplePolicyGuard (Ref)", color="#94a3b8", alpha=0.90)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax2.annotate(f"{h:.0f}%", xy=(bar.get_x() + bar.get_width() / 2, h),
                         xytext=(0, 3), textcoords="offset points", ha="center", va="bottom", fontsize=7.8)
    ax2.set_xticks(x)
    ax2.set_xticklabels([m[0] for m in metrics], fontsize=8.3)
    ax2.set_ylabel("Score (%)")
    ax2.set_ylim(0, 118)
    ax2.set_title("Live Jev-1.14.0 Head-to-Head: ProvenanceFence vs. Reference", fontsize=10.3, fontweight="bold")
    ax2.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=2, frameon=False, fontsize=8.4)

    fig.tight_layout()
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES_DIR / "fig2_live_jev_head_to_head.png", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    off_p = RESULTS_DIR / "offline_ablation_results.json"
    live_p = RESULTS_DIR / "live_jev_results.json"
    if off_p.exists():
        plot_ablation_comparison(json.loads(off_p.read_text(encoding="utf-8")))
        print("Generated fig1_ablation_and_comparison.png")
    if live_p.exists():
        plot_live_jev_head_to_head(json.loads(live_p.read_text(encoding="utf-8")))
        print("Generated fig2_live_jev_head_to_head.png")


if __name__ == "__main__":
    main()
