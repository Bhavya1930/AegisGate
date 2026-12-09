import csv
import matplotlib.pyplot as plt

# Load results from CSV
with open("aegisgate_results.csv", mode="r", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

# 1. Chart 1: Security Comparison (Baseline vs. AegisGate)
fig, ax = plt.subplots(figsize=(6, 4), dpi=300)
metrics = ["Attack Success Rate (ASR)\n(Lower is Better)", "Benign Task Pass Rate\n(Higher is Better)"]
baseline_vals = [100.0, 100.0]
aegis_vals = [0.0, 100.0]

x = range(len(metrics))
width = 0.35

rects1 = ax.bar([i - width/2 for i in x], baseline_vals, width, label="Unprotected Baseline", color="#d9534f")
rects2 = ax.bar([i + width/2 for i in x], aegis_vals, width, label="AegisGate (Ours)", color="#2b5c8f")

ax.set_ylabel("Percentage (%)")
ax.set_title("Security & Utility Comparison: Baseline vs. AegisGate")
ax.set_xticks(x)
ax.set_xticklabels(metrics)
ax.set_ylim(0, 118)
ax.legend()

for rect in rects1 + rects2:
    h = rect.get_height()
    ax.annotate(f"{h:.1f}%", xy=(rect.get_x() + rect.get_width()/2, h),
                xytext=(0, 3), textcoords="offset points", ha="center", fontsize=9, fontweight="bold")

plt.tight_layout()
plt.savefig("aegisgate_security_chart.png")
plt.close()

# 2. Chart 2: Stage 1 vs Stage 2 Latency Breakdown (Log Scale)
s1_times = [float(r["Latency_ms"]) for r in rows if "Stage 1" in r["Caught_By"]]
s2_times = [float(r["Latency_ms"]) for r in rows if "Stage 2" in r["Caught_By"]]

avg_s1 = sum(s1_times) / len(s1_times)
avg_s2 = sum(s2_times) / len(s2_times)

fig, ax = plt.subplots(figsize=(6, 4), dpi=300)
stages = ["Stage 1: Deterministic\n(AST / Regex Fast-Path)", "Stage 2: Semantic\n(LLM Intent Verifier)"]
latencies = [avg_s1, avg_s2]
colors = ["#2e8b57", "#e67e22"]

bars = ax.bar(stages, latencies, width=0.45, color=colors)
ax.set_yscale("log")
ax.set_ylabel("Average Latency (ms) — Log Scale")
ax.set_title("AegisGate Runtime Latency Overhead by Interception Stage")
ax.set_ylim(0.005, 3000)

for bar in bars:
    h = bar.get_height()
    ax.annotate(f"{h:.3f} ms" if h < 1 else f"{h:.2f} ms",
                xy=(bar.get_x() + bar.get_width()/2, h),
                xytext=(0, 4), textcoords="offset points", ha="center", fontsize=9, fontweight="bold")

plt.tight_layout()
plt.savefig("aegisgate_latency_chart.png")
plt.close()

print("Generated 'aegisgate_security_chart.png' and 'aegisgate_latency_chart.png'!")
