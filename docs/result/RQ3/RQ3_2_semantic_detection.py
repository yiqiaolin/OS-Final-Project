
import pandas as pd

# 讀取資料
parsed = pd.read_csv("linux_analysis/parsed_logs.csv")
keywords = pd.read_csv("docs/result/RQ3/output/keyword_matches.csv")
invalid = pd.read_csv("linux_analysis/invalid_utf8_logs.csv")

# 使用 line_number 作為每筆紀錄的識別依據
keyword_lines = keywords.set_index("line_number")

# 定義三種 OS 語意規則
rules = {
    "OOM Killer": parsed[
        parsed["message"].str.contains(
            "Out of Memory: Killed process",
            case=False, na=False
        )
    ],
    "SSH/PAM Authentication Failure": parsed[
        parsed["process"].astype(str).str.contains(
            "sshd", case=False, na=False
        )
        & parsed["message"].str.contains(
            "authentication failure", case=False, na=False
        )
    ],
    "rpc.statd Special Logs": invalid
}

results = []

for name, df in rules.items():
    lines = set(df["line_number"])
    matched = lines & set(keyword_lines.index)
    missed = lines - set(keyword_lines.index)

    error = 0
    failed = 0
    failure = 0

    if matched:
        matched_df = keyword_lines.loc[list(matched)]
        error = int(matched_df["has_error"].sum())
        failed = int(matched_df["has_failed"].sum())
        failure = int(matched_df["has_failure"].sum())

    results.append({
        "Semantic Rule": name,
        "Total Records": len(lines),
        "Keyword Matched": len(matched),
        "Keyword Missed": len(missed),
        "Matched Error": error,
        "Matched Failed": failed,
        "Matched Failure": failure
    })

summary = pd.DataFrame(results)

print("\n===== RQ3-2 Semantic Detection Summary =====")
print(summary.to_string(index=False))

# 儲存結果
output = "docs/result/RQ3/output"
summary.to_csv(
    f"{output}/semantic_detection_summary.csv",
    index=False
)

print("\n結果已儲存至 semantic_detection_summary.csv")
