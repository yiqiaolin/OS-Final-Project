
from pathlib import Path
import pandas as pd
import re
from itertools import product

# ==========================================
# 1. 路徑設定
# ==========================================

# 自動取得專案根目錄
PROJECT_ROOT = Path(__file__).resolve().parents[3]

# 輸入資料
INPUT_FILE = PROJECT_ROOT / "linux_analysis" / "parsed_logs.csv"

# 輸出資料夾
OUTPUT_DIR = Path(__file__).resolve().parent / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# ==========================================
# 2. 偵測規則
# ==========================================

KEYWORDS = ["error", "failed", "failure"]

# 不區分大小寫，使用完整單字匹配
PATTERNS = {
    keyword: re.compile(rf"\b{re.escape(keyword)}\b", re.IGNORECASE)
    for keyword in KEYWORDS
}

# ==========================================
# 3. 讀取資料
# ==========================================

print("Reading dataset...")

df = pd.read_csv(INPUT_FILE)

required_columns = [
    "line_number",
    "timestamp",
    "process",
    "message"
]

for column in required_columns:
    if column not in df.columns:
        raise ValueError(f"Missing required column: {column}")

df["message"] = df["message"].fillna("").astype(str)

print(f"Total log records: {len(df)}")

# ==========================================
# 4. 執行關鍵字偵測
# ==========================================

print("\nRunning keyword detection...")

for keyword, pattern in PATTERNS.items():
    column = f"has_{keyword}"

    df[column] = df["message"].apply(
        lambda message: bool(pattern.search(message))
    )

# 找出至少命中一個關鍵字的紀錄
flag_columns = [f"has_{keyword}" for keyword in KEYWORDS]

matched_df = df[df[flag_columns].any(axis=1)].copy()

# 記錄每筆日誌命中的關鍵字
matched_df["matched_keywords"] = matched_df.apply(
    lambda row: ", ".join(
        keyword
        for keyword in KEYWORDS
        if row[f"has_{keyword}"]
    ),
    axis=1
)

# ==========================================
# 5. 各關鍵字統計
# ==========================================

summary_rows = []

for keyword in KEYWORDS:
    column = f"has_{keyword}"

    matched_count = int(df[column].sum())

    # 只被這個關鍵字命中的紀錄
    other_columns = [
        f"has_{other}"
        for other in KEYWORDS
        if other != keyword
    ]

    unique_count = int(
        (df[column] & ~df[other_columns].any(axis=1)).sum()
    )

    summary_rows.append({
        "keyword": keyword,
        "matched_records": matched_count,
        "unique_records": unique_count,
        "overlapping_records": matched_count - unique_count,
        "percentage_of_all_logs": round(
            matched_count / len(df) * 100, 4
        )
    })

summary_df = pd.DataFrame(summary_rows)

summary_df.to_csv(
    OUTPUT_DIR / "keyword_summary.csv",
    index=False,
    encoding="utf-8-sig"
)

# ==========================================
# 6. 關鍵字重疊分析
# ==========================================

overlap_rows = []

for combination in product([False, True], repeat=len(KEYWORDS)):

    if not any(combination):
        continue

    mask = pd.Series(True, index=df.index)

    for keyword, is_matched in zip(KEYWORDS, combination):
        column = f"has_{keyword}"

        if is_matched:
            mask &= df[column]
        else:
            mask &= ~df[column]

    matched_keywords = [
        keyword
        for keyword, is_matched in zip(KEYWORDS, combination)
        if is_matched
    ]

    overlap_rows.append({
        "matched_keywords": " + ".join(matched_keywords),
        "record_count": int(mask.sum())
    })

overlap_df = pd.DataFrame(overlap_rows)

overlap_df.to_csv(
    OUTPUT_DIR / "keyword_overlap.csv",
    index=False,
    encoding="utf-8-sig"
)

# ==========================================
# 7. 輸出逐筆命中紀錄
# ==========================================

output_columns = [
    column for column in df.columns
    if column in matched_df.columns
]

matched_df[output_columns].to_csv(
    OUTPUT_DIR / "keyword_matches.csv",
    index=False,
    encoding="utf-8-sig"
)

# ==========================================
# 8. 顯示分析結果
# ==========================================

print("\n========== Keyword Summary ==========")
print(summary_df.to_string(index=False))

print("\n========== Keyword Overlap ==========")
print(overlap_df.to_string(index=False))

print("\nTotal unique matched records:", len(matched_df))

print("\nOutput files saved to:")
print(OUTPUT_DIR)

print("\nAnalysis completed!")
