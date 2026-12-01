
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

# 專案路徑
PROJECT_ROOT = Path(__file__).resolve().parents[3]
OUTPUT_DIR = Path(__file__).resolve().parent / "output"

# 讀取統計結果
df = pd.read_csv(OUTPUT_DIR / "keyword_summary.csv")

# 設定圖表
plt.figure(figsize=(8, 5))

plt.bar(df["keyword"], df["matched_records"])

plt.title("Keyword Detection Frequency")
plt.xlabel("Keyword")
plt.ylabel("Number of Matched Log Records")

# 顯示數值
for i, value in enumerate(df["matched_records"]):
    plt.text(i, value, f"{value:,}", ha="center", va="bottom")

plt.tight_layout()

# 儲存圖片
plt.savefig(
    OUTPUT_DIR / "figure1_keyword_frequency.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()


# ==========================================
# Figure 2: Keyword Overlap and Unique Matches
# ==========================================

overlap_df = pd.read_csv(OUTPUT_DIR / "keyword_overlap.csv")

# 固定組合順序，方便閱讀
category_order = [
    "error",
    "failed",
    "failure",
    "failed + failure",
    "error + failed",
    "error + failure",
    "error + failed + failure"
]

overlap_df = (
    overlap_df.set_index("matched_keywords")
    .reindex(category_order, fill_value=0)
    .reset_index()
)

plt.figure(figsize=(10, 6))

plt.barh(
    overlap_df["matched_keywords"],
    overlap_df["record_count"]
)

plt.title("Keyword Overlap and Unique Matches")
plt.xlabel("Number of Matched Log Records")
plt.ylabel("Keyword Combination")

# 顯示數值
for i, value in enumerate(overlap_df["record_count"]):
    plt.text(
        value + 10,
        i,
        f"{value:,}",
        va="center"
    )

plt.gca().invert_yaxis()
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "figure2_keyword_overlap.png",
    dpi=300,
    bbox_inches="tight"
)

plt.close()
