import pandas as pd
import matplotlib.pyplot as plt

# 讀取統計結果
df = pd.read_csv(
    "docs/result/RQ3/output/semantic_detection_summary.csv"
)

plt.rcParams["font.sans-serif"] = [
    "Arial Unicode MS",
    "Heiti TC",
    "sans-serif"
]
plt.rcParams["axes.unicode_minus"] = False

# 圖表
plt.figure(figsize=(10, 6))

bars = plt.bar(
    df["Semantic Rule"],
    df["Total Records"]
)

plt.title("RQ3-2: OS Semantic Rule Detection")
plt.xlabel("Semantic Rule")
plt.ylabel("Number of Log Records")
plt.xticks(rotation=15, ha="right")

# 數量標籤
for bar in bars:
    height = bar.get_height()
    plt.text(
        bar.get_x() + bar.get_width() / 2,
        height,
        f"{int(height):,}",
        ha="center",
        va="bottom"
    )

plt.tight_layout()

plt.savefig(
    "docs/result/RQ3/output/figure1_semantic_detection.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()

print("Figure 1 saved.")

# Figure 2: Keyword Detection Comparison

plt.figure(figsize=(10, 6))

x = range(len(df))
width = 0.35

matched = plt.bar(
    [i - width / 2 for i in x],
    df["Keyword Matched"],
    width,
    label="Keyword Matched"
)

missed = plt.bar(
    [i + width / 2 for i in x],
    df["Keyword Missed"],
    width,
    label="Keyword Missed"
)

plt.title("RQ3-2: Keyword Detection vs. OS Semantic Detection")
plt.xlabel("Semantic Rule")
plt.ylabel("Number of Log Records")
plt.xticks(list(x), df["Semantic Rule"], rotation=15, ha="right")
plt.legend()

# 數量標籤
for bars in [matched, missed]:
    for bar in bars:
        height = bar.get_height()
        if height > 0:
            plt.text(
                bar.get_x() + bar.get_width() / 2,
                height,
                f"{int(height):,}",
                ha="center",
                va="bottom"
            )

plt.tight_layout()

plt.savefig(
    "docs/result/RQ3/output/figure2_keyword_comparison.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()

print("Figure 2 saved.")