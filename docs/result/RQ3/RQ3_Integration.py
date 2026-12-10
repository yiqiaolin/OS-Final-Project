from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

# =========================================================
# 1. 路徑設定
# =========================================================
ROOT = Path(".")
RQ3_DIR = ROOT / "docs/result/RQ3"
OUTPUT_DIR = RQ3_DIR / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

parsed_path = ROOT / "linux_analysis/parsed_logs.csv"
invalid_path = ROOT / "linux_analysis/invalid_utf8_logs.csv"
keyword_path = OUTPUT_DIR / "keyword_matches.csv"
temporal_path = OUTPUT_DIR / "rq3_3_temporal_burst_results.csv"

# =========================================================
# 2. 讀取資料
# =========================================================
parsed = pd.read_csv(parsed_path)
invalid = pd.read_csv(invalid_path)
keyword = pd.read_csv(keyword_path)
temporal = pd.read_csv(temporal_path)

def line_set(df):
    return set(pd.to_numeric(df["line_number"], errors="coerce")
               .dropna().astype(int))

# =========================================================
# 3. RQ3-1：Keyword-based Detection
# =========================================================
rq31 = line_set(keyword)

# =========================================================
# 4. RQ3-2：OS-Semantic Rule-based Detection
# =========================================================
message = parsed["message"].fillna("").astype(str)
process = parsed["process"].fillna("").astype(str)

# Rule 1：OOM Killer
oom_mask = message.str.contains(
    "Out of Memory: Killed process",
    case=False,
    regex=False
)

# Rule 2：SSH/PAM Authentication Failure
ssh_mask = (
    process.str.contains("sshd", case=False, regex=False)
    & message.str.contains("authentication failure",
                           case=False, regex=False)
)

oom_lines = line_set(parsed.loc[oom_mask])
ssh_lines = line_set(parsed.loc[ssh_mask])

# Rule 3：rpc.statd 特殊日誌
rpc_lines = line_set(invalid)

# 三項規則取聯集，避免重複計算
rq32 = oom_lines | ssh_lines | rpc_lines

# =========================================================
# 5. RQ3-3：Temporal Density-based Detection
# =========================================================
rq33 = line_set(temporal)

# =========================================================
# 6. 資料品質檢查
# =========================================================
methods = {
    "RQ3-1 Keyword": rq31,
    "RQ3-2 Semantic": rq32,
    "RQ3-3 Temporal": rq33,
}

print("\n========== 資料品質檢查 ==========")
print(f"Parsed logs：{len(parsed)} 筆")
print(f"Invalid UTF-8 logs：{len(invalid)} 筆")
print(f"Keyword CSV：{len(keyword)} 筆")
print(f"Temporal CSV：{len(temporal)} 筆")

for name, df in [
    ("parsed_logs", parsed),
    ("invalid_utf8_logs", invalid),
    ("keyword_matches", keyword),
    ("temporal_results", temporal),
]:
    duplicated = df["line_number"].duplicated().sum()
    print(f"{name} 重複行號：{duplicated}")

# =========================================================
# 7. 各方法偵測數量
# =========================================================
summary = pd.DataFrame([
    {
        "Method": name,
        "Detected Records": len(lines)
    }
    for name, lines in methods.items()
])

# =========================================================
# 8. 兩兩交集與三者交集
# =========================================================
overlap = pd.DataFrame([
    {
        "Comparison": "RQ3-1 ∩ RQ3-2",
        "Records": len(rq31 & rq32)
    },
    {
        "Comparison": "RQ3-1 ∩ RQ3-3",
        "Records": len(rq31 & rq33)
    },
    {
        "Comparison": "RQ3-2 ∩ RQ3-3",
        "Records": len(rq32 & rq33)
    },
    {
        "Comparison": "All Three",
        "Records": len(rq31 & rq32 & rq33)
    },
])

# =========================================================
# 9. 七種互斥區域
# =========================================================
regions = {
    "Only RQ3-1": rq31 - rq32 - rq33,
    "Only RQ3-2": rq32 - rq31 - rq33,
    "Only RQ3-3": rq33 - rq31 - rq32,
    "RQ3-1 + RQ3-2 only": (rq31 & rq32) - rq33,
    "RQ3-1 + RQ3-3 only": (rq31 & rq33) - rq32,
    "RQ3-2 + RQ3-3 only": (rq32 & rq33) - rq31,
    "All Three": rq31 & rq32 & rq33,
}

region_summary = pd.DataFrame([
    {
        "Region": name,
        "Records": len(lines)
    }
    for name, lines in regions.items()
])

union = rq31 | rq32 | rq33

# =========================================================
# 10. 輸出逐筆偵測標記
# =========================================================
all_lines = sorted(union)

detail = pd.DataFrame({"line_number": all_lines})
detail["RQ3_1_Keyword"] = detail["line_number"].isin(rq31)
detail["RQ3_2_Semantic"] = detail["line_number"].isin(rq32)
detail["RQ3_3_Temporal"] = detail["line_number"].isin(rq33)

detail.to_csv(
    OUTPUT_DIR / "integration_detection_details.csv",
    index=False
)

# =========================================================
# 11. 輸出統計 CSV
# =========================================================
summary.to_csv(
    OUTPUT_DIR / "integration_method_summary.csv",
    index=False
)

overlap.to_csv(
    OUTPUT_DIR / "integration_overlap_summary.csv",
    index=False
)

region_summary.to_csv(
    OUTPUT_DIR / "integration_venn_regions.csv",
    index=False
)

# =========================================================
# 12. 圖表一：各方法偵測數量
# =========================================================
plt.figure(figsize=(9, 6))
plt.bar(summary["Method"], summary["Detected Records"])
plt.title("Detection Records by Method")
plt.xlabel("Detection Method")
plt.ylabel("Number of Records")
plt.xticks(rotation=10)
plt.tight_layout()
plt.savefig(
    OUTPUT_DIR / "integration_figure1_method_comparison.png",
    dpi=300
)
plt.close()

# =========================================================
# 13. 圖表二：七種互斥交集區域
# =========================================================
plt.figure(figsize=(11, 6))
plt.barh(region_summary["Region"], region_summary["Records"])
plt.title("Exclusive Detection Regions")
plt.xlabel("Number of Records")
plt.ylabel("Detection Combination")
plt.tight_layout()
plt.savefig(
    OUTPUT_DIR / "integration_figure2_overlap_regions.png",
    dpi=300
)
plt.close()

# =========================================================
# 14. 最終結果與一致性檢查
# =========================================================
print("\n========== 各方法偵測數量 ==========")
print(summary.to_string(index=False))

print("\n========== 兩兩交集 ==========")
print(overlap.to_string(index=False))

print("\n========== 七種互斥區域 ==========")
print(region_summary.to_string(index=False))

print("\n========== 整合結果 ==========")
print(f"RQ3-1：{len(rq31):,} 筆")
print(f"RQ3-2：{len(rq32):,} 筆")
print(f"RQ3-3：{len(rq33):,} 筆")
print(f"三種方法聯集：{len(union):,} 筆")
print(f"三種方法共同偵測：{len(rq31 & rq32 & rq33):,} 筆")

region_total = sum(len(x) for x in regions.values())
print(f"七種互斥區域加總：{region_total:,} 筆")
print(f"聯集與區域加總一致：{region_total == len(union)}")

print("\n結果已輸出至：", OUTPUT_DIR)
