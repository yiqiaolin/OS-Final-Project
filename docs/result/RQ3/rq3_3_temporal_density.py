import re
import pandas as pd
import matplotlib.pyplot as plt
from pathlib import Path

# ==========================================
# 1. 設定路徑
# ==========================================

# 取得目前程式所在位置：docs/result/RQ3
SCRIPT_DIR = Path(__file__).resolve().parent

# 取得專案根目錄：OS-Final-Project
PROJECT_ROOT = SCRIPT_DIR.parents[2]

# 原始 Linux 日誌
LOG_PATH = PROJECT_ROOT / "dataset" / "Linux.log"

# 統一輸出資料夾
OUTPUT_DIR = SCRIPT_DIR / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

print("Log file:", LOG_PATH)
print("Log file exists:", LOG_PATH.exists())
print("Output directory:", OUTPUT_DIR)

if not LOG_PATH.exists():
    raise FileNotFoundError(f"找不到原始日誌檔案：{LOG_PATH}")


# ==========================================
# 2. 讀取並解析原始 Linux.log（目標：25,549 筆）
# ==========================================

LOG_HEADER_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<body>.*)$"
)

# 支援標準 proc: msg、proc[pid]: msg，以及 syslogd 1.4.1: restart.
STD_PROC_PATTERN = re.compile(
    r"^(?P<proc>[^:\[\s]+)(?:\s+[\d.]+)?(?:\[\d+\])?:\s*(?P<message>.*)$"
)

# 支援 -- root[2421]: ROOT LOGIN ON tty2
DASH_ROOT_PATTERN = re.compile(
    r"^--\s+(?P<proc>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}

# 若跑出來的解析數與 25549 差幾筆，可調整這兩個開關做微調
INCLUDE_DASH_ROOT = True
INCLUDE_REPEATED = False


def parse_log_line(raw_line: str):
    m = LOG_HEADER_PATTERN.match(raw_line.rstrip("\r\n"))
    if not m:
        return None

    body = m.group("body").strip()

    pm = STD_PROC_PATTERN.match(body)
    if pm:
        proc = pm.group("proc")
        msg = pm.group("message")
    elif INCLUDE_DASH_ROOT and DASH_ROOT_PATTERN.match(body):
        dm = DASH_ROOT_PATTERN.match(body)
        proc = dm.group("proc")
        msg = dm.group("message")
    elif INCLUDE_REPEATED and body.startswith("last message repeated "):
        proc = "syslogd"
        msg = body
    else:
        return None

    return {
        "month": m.group("month"),
        "day": int(m.group("day")),
        "time": m.group("time"),
        "host": m.group("host"),
        "proc": proc,
        "message": msg,
    }


rows = []
unmatched = []
total_lines = 0
current_year = 2005
prev_month = None

with open(LOG_PATH, "r", encoding="utf-8", errors="replace") as f:
    for line_num, raw_line in enumerate(f, start=1):
        total_lines += 1
        parsed = parse_log_line(raw_line)

        if not parsed:
            unmatched.append((line_num, raw_line.rstrip("\r\n")))
            continue

        mon_num = MONTH_MAP[parsed["month"]]

        # 處理跨年（例如從 Dec 跳到 Jan）
        if prev_month is not None and mon_num < prev_month and (prev_month - mon_num) >= 6:
            current_year += 1

        prev_month = mon_num

        ts_str = (
            f"{current_year}-{mon_num:02d}-"
            f"{parsed['day']:02d} {parsed['time']}"
        )

        rows.append({
            "line_number": line_num,
            "timestamp": pd.to_datetime(ts_str),
            "process": parsed["proc"],
            "message": parsed["message"],
        })

df = pd.DataFrame(rows)

if df.empty:
    raise ValueError("沒有成功解析任何日誌，請檢查 Linux.log 格式。")


# 建立簡易事件模板
# 把數字、IP 遮罩掉，方便統計哪類事件暴增
def make_template(msg: str) -> str:
    msg = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", msg)
    msg = re.sub(r"\b\d+\b", "<NUM>", msg)
    return msg


df["event_type"] = (
    df["process"] + ": " + df["message"].apply(make_template)
)

parse_rate = (len(df) / total_lines * 100) if total_lines else 0.0
print(
    f"原始總行數: {total_lines} | "
    f"成功解析日誌筆數: {len(df)} | "
    f"未匹配行數: {len(unmatched)} | "
    f"解析率: {parse_rate:.2f}%"
)


# ==========================================
# 3. 時間密度計算與候選時間窗偵測
#    預設 1min，門檻 20
# ==========================================

def detect_bursts(
    data: pd.DataFrame,
    freq: str = "1min",
    threshold: int = 20
):
    d = data.copy()
    d["bucket"] = d["timestamp"].dt.floor(freq)

    # 統計每個時間桶的事件數
    counts = (
        d.groupby("bucket")
        .size()
        .rename("event_count")
        .to_frame()
    )

    step = pd.tseries.frequencies.to_offset(freq)

    # 篩選達標的時間桶
    high = counts[counts["event_count"] >= threshold].copy()

    windows = []

    if not high.empty:
        # 合併連續時間窗
        high["window_id"] = (
            high.index.to_series().diff() > step
        ).cumsum()

        for wid, grp in high.groupby("window_id"):
            start_t = grp.index.min()
            end_t = grp.index.max() + step

            sub = d[
                (d["timestamp"] >= start_t) &
                (d["timestamp"] < end_t)
            ]

            top_proc = sub["process"].value_counts().head(3).to_dict()
            top_evt = sub["event_type"].value_counts().head(2).to_dict()

            windows.append({
                "window_id": wid,
                "start": start_t,
                "end": end_t,
                "duration_buckets": len(grp),
                "total_logs": len(sub),
                "peak_per_bucket": int(grp["event_count"].max()),
                "top_processes": str(top_proc),
                "top_events": str(top_evt),
            })

    window_columns = [
        "window_id",
        "start",
        "end",
        "duration_buckets",
        "total_logs",
        "peak_per_bucket",
        "top_processes",
        "top_events",
    ]

    return (
        counts.reset_index(),
        pd.DataFrame(windows, columns=window_columns)
    )


counts_1m, windows_20 = detect_bursts(
    df,
    freq="1min",
    threshold=20
)

print("\n=== 門檻 >= 20 筆/分鐘的候選時間窗 ===")

if not windows_20.empty:
    print(
        windows_20[
            [
                "window_id",
                "start",
                "end",
                "duration_buckets",
                "total_logs",
                "peak_per_bucket",
                "top_processes",
            ]
        ]
    )
else:
    print("沒有偵測到符合條件的候選時間窗。")


# ==========================================
# 4. 敏感度分析
#    比較不同門檻與時間窗口
# ==========================================

experiments = [
    ("1min", 10),
    ("1min", 20),
    ("1min", 30),
    ("1min", 50),
    ("5min", 50),
    ("5min", 100),
]

sens_rows = []

for freq, th in experiments:
    _, w_df = detect_bursts(df, freq=freq, threshold=th)

    sens_rows.append({
        "time_window": freq,
        "threshold": th,
        "candidate_windows": len(w_df),
        "total_detected_logs": (
            int(w_df["total_logs"].sum())
            if len(w_df)
            else 0
        ),
    })

sensitivity_df = pd.DataFrame(sens_rows)

print("\n=== 不同門檻與時間窗口敏感度比較 ===")
print(sensitivity_df)


# ==========================================
# 5. 找出單筆看似普通，但短時間大量出現的事件
# ==========================================

# 標記哪些日誌落在 threshold=20 的候選時間窗內
df["in_burst"] = False

for _, w in windows_20.iterrows():
    mask = (
        (df["timestamp"] >= w["start"]) &
        (df["timestamp"] < w["end"])
    )

    df.loc[mask, "in_burst"] = True


# 篩出沒有常見錯誤關鍵字，
# 但在高密度時間窗內出現的事件類型
kw_regex = re.compile(
    r"error|fail|panic|warn|refused|denied|invalid",
    re.IGNORECASE
)

normal_looking = df[
    df["in_burst"] &
    (~df["message"].str.contains(kw_regex, na=False))
]

print("\n=== 無明顯錯誤關鍵字、但在高密度時段出現的 Top 10 事件 ===")

print(
    normal_looking["event_type"]
    .value_counts()
    .head(10)
)


# ==========================================
# 6. 輸出統一資料格式 CSV
#    供後續與另外兩種方法整合
# ==========================================

result_3_3 = df[df["in_burst"]].copy()

result_3_3["detection_method"] = "temporal_burst"

result_3_3 = result_3_3[
    [
        "line_number",
        "timestamp",
        "process",
        "message",
        "detection_method",
        "event_type",
    ]
]

result_3_3.to_csv(
    OUTPUT_DIR / "rq3_3_temporal_burst_results.csv",
    index=False,
    encoding="utf-8-sig"
)

windows_20.to_csv(
    OUTPUT_DIR / "rq3_3_candidate_windows.csv",
    index=False,
    encoding="utf-8-sig"
)

sensitivity_df.to_csv(
    OUTPUT_DIR / "rq3_3_sensitivity_analysis.csv",
    index=False,
    encoding="utf-8-sig"
)


# ==========================================
# 7. 畫出每分鐘事件數量分布圖
# ==========================================

plt.figure(figsize=(12, 4))

plt.plot(
    counts_1m["bucket"],
    counts_1m["event_count"],
    linewidth=0.8,
    label="Events / min"
)

plt.axhline(
    20,
    color="red",
    linestyle="--",
    linewidth=1,
    label="Threshold = 20"
)

plt.title("Linux Logs - Events per Minute (Temporal Density)")
plt.xlabel("Time")
plt.ylabel("Event Count")
plt.legend()
plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "rq3_3_events_per_minute.png",
    dpi=200,
    bbox_inches="tight"
)

plt.close()


# ==========================================
# 8. 完成訊息
# ==========================================

print("\n分析完成！已輸出以下結果：")

print(OUTPUT_DIR / "rq3_3_temporal_burst_results.csv")
print(OUTPUT_DIR / "rq3_3_candidate_windows.csv")
print(OUTPUT_DIR / "rq3_3_sensitivity_analysis.csv")
print(OUTPUT_DIR / "rq3_3_events_per_minute.png")