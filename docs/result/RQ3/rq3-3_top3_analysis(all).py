from pathlib import Path
import re
import pandas as pd

# ==========================================
# 1. 設定專案路徑
# ==========================================

# 目前程式所在資料夾：docs/result/RQ3
SCRIPT_DIR = Path(__file__).resolve().parent

# 專案根目錄：OS-Final-Project
PROJECT_ROOT = SCRIPT_DIR.parents[2]
if not (PROJECT_ROOT / "dataset" / "Linux.log").exists() and (SCRIPT_DIR.parent / "dataset" / "Linux.log").exists():
    PROJECT_ROOT = SCRIPT_DIR.parent

# 原始 Linux 日誌
LOG_PATH = PROJECT_ROOT / "dataset" / "Linux.log"

# 統一輸出資料夾
OUTPUT_DIR = SCRIPT_DIR / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# 主程式產生的候選時間窗 CSV
WINDOWS_PATH = OUTPUT_DIR / "rq3_3_candidate_windows.csv"
if not WINDOWS_PATH.exists():
    # 備援路徑：若候選窗 CSV 放在專案根目錄或同層
    for candidate in [
        PROJECT_ROOT / "rq3_3_candidate_windows.csv",
        SCRIPT_DIR / "rq3_3_candidate_windows.csv",
    ]:
        if candidate.exists():
            WINDOWS_PATH = candidate
            break


# ==========================================
# 2. 日誌解析設定
# ==========================================

LOG_HEADER_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<body>.*)$"
)


STD_PROC_PATTERN = re.compile(
    r"^(?P<proc>[^:\[\s]+)(?:\s+[\d.]+)?(?:\[\d+\])?:\s*(?P<message>.*)$"
)


DASH_ROOT_PATTERN = re.compile(
    r"^--\s+(?P<proc>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


INCLUDE_DASH_ROOT = True
INCLUDE_REPEATED = False


# ==========================================
# 3. 讀取並解析 Linux 日誌
# ==========================================

def parse_log_line(raw: str):
    m = LOG_HEADER_PATTERN.match(raw.rstrip("\r\n"))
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


def load_logs_df(log_path: Path):
    rows = []
    unmatched = []
    total_lines = 0
    year = 2005
    prev_mon = None

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_num, raw in enumerate(f, start=1):
            total_lines += 1
            parsed = parse_log_line(raw)
            if not parsed:
                unmatched.append((line_num, raw.rstrip("\r\n")))
                continue

            mon = MONTH_MAP[parsed["month"]]

            # 處理跨年
            if prev_mon is not None and mon < prev_mon and (prev_mon - mon) >= 6:
                year += 1
            prev_mon = mon

            ts_str = f"{year}-{mon:02d}-{parsed['day']:02d} {parsed['time']}"
            msg = parsed["message"]
            proc = parsed["proc"]

            # 建立事件模板
            tmpl = re.sub(
                r"\b\d{1,3}(?:\.\d{1,3}){3}\b",
                "<IP>",
                msg
            )
            tmpl = re.sub(r"\b\d+\b", "<NUM>", tmpl)

            rows.append({
                "line_number": line_num,
                "timestamp": pd.to_datetime(ts_str),
                "process": proc,
                "message": msg,
                "event_type": f"{proc}: {tmpl}",
            })

    stats = {
        "total_lines": total_lines,
        "parsed_count": len(rows),
        "unmatched_count": len(unmatched),
        "parse_rate": (len(rows) / total_lines * 100) if total_lines else 0.0,
    }
    return pd.DataFrame(rows), unmatched, stats


# ==========================================
# 4. 分析 Top 3 高密度時間窗
# ==========================================

def analyze_top3_by_total_logs(
    df: pd.DataFrame,
    windows_df: pd.DataFrame,
    top_k: int = 3,
    top_n_events: int = 5,
):
    if windows_df is None or windows_df.empty:
        print("目前沒有候選時間窗，無法分析。")
        return pd.DataFrame(), pd.DataFrame()

    top_windows = (
        windows_df.sort_values("total_logs", ascending=False)
        .head(top_k)
        .reset_index(drop=True)
    )

    per_window_rows = []
    top3_mask = pd.Series(False, index=df.index)

    for rank, w in top_windows.iterrows():
        mask = (df["timestamp"] >= w["start"]) & (df["timestamp"] < w["end"])
        top3_mask |= mask
        sub = df[mask]
        total = len(sub)
        if total == 0:
            continue

        vc = sub["event_type"].value_counts()
        details = [
            f"{evt}（{cnt} 筆, {cnt / total * 100:.1f}%）"
            for evt, cnt in vc.head(top_n_events).items()
        ]
        pattern = "單一事件主導" if (vc.iloc[0] / total) >= 0.7 else "多事件混合"

        per_window_rows.append({
            "top_rank": rank + 1,
            "start": w["start"],
            "end": w["end"],
            "total_logs": total,
            "peak_per_bucket": w.get("peak_per_bucket", None),
            "unique_types": sub["event_type"].nunique(),
            "pattern": pattern,
            "events_breakdown": " | ".join(details),
        })

    per_top3_df = pd.DataFrame(per_window_rows)

    # Top 3 時間窗合併事件排行
    top3_logs = df[top3_mask]

    top3_overall = (
        top3_logs["event_type"]
        .value_counts()
        .rename_axis("event_type")
        .to_frame("count")
    )

    top3_overall["pct_in_top3"] = (
        top3_overall["count"] / max(len(top3_logs), 1) * 100
    ).round(1)

    return per_top3_df, top3_overall.reset_index()


# ==========================================
# 5. 分析 Top 3 時間窗內重複出現的訊息
# ==========================================

def collect_top3_repeated_messages(
    df: pd.DataFrame,
    windows_df: pd.DataFrame,
    top_k: int = 3,
    top_m_msgs: int = 5,
) -> pd.DataFrame:
    if windows_df is None or windows_df.empty:
        return pd.DataFrame()

    top_windows = (
        windows_df.sort_values("total_logs", ascending=False)
        .head(top_k)
        .reset_index(drop=True)
    )

    rep_rows = []

    for rank, w in top_windows.iterrows():
        sub = df[(df["timestamp"] >= w["start"]) & (df["timestamp"] < w["end"])]
        total = len(sub)
        print(
            f"\n================ Top {rank + 1}: "
            f"{w['start']} ~ {w['end']} "
            f"(共 {total} 筆) ================"
        )

        msg_counts = (
            sub.groupby(["process", "message"], dropna=False)
            .size()
            .reset_index(name="count")
            .sort_values("count", ascending=False)
            .head(top_m_msgs)
        )

        msg_counts.insert(0, "top_rank", rank + 1)
        msg_counts.insert(1, "window_start", w["start"])
        msg_counts.insert(2, "window_end", w["end"])
        msg_counts["pct_in_window"] = (
            msg_counts["count"] / max(total, 1) * 100
        ).round(1)

        for _, r in msg_counts.iterrows():
            print(
                f"  [{r['count']} 筆 / {r['pct_in_window']:.1f}%] "
                f"({r['process']}) {r['message']}"
            )

        rep_rows.append(msg_counts)

    return pd.concat(rep_rows, ignore_index=True) if rep_rows else pd.DataFrame()


# ==========================================
# 6. 主程式
# ==========================================

if __name__ == "__main__":

    # 檢查輸入檔案
    if not LOG_PATH.exists():
        raise FileNotFoundError(f"找不到 Linux.log：{LOG_PATH}")

    if not WINDOWS_PATH.exists():
        raise FileNotFoundError(
            f"找不到候選時間窗 CSV：{WINDOWS_PATH}\n"
            "請先執行 rq3_3_temporal_density.py"
        )

    print("原始日誌：", LOG_PATH)
    print("候選時間窗：", WINDOWS_PATH)
    print("輸出資料夾：", OUTPUT_DIR)

    # 讀取資料
    df, unmatched, stats = load_logs_df(LOG_PATH)
    print(
        f"\n原始總行數: {stats['total_lines']} | "
        f"成功解析筆數: {stats['parsed_count']} | "
        f"未匹配行數: {stats['unmatched_count']} | "
        f"解析率: {stats['parse_rate']:.2f}%"
    )

    if df.empty:
        raise ValueError("沒有成功解析任何日誌。")

    windows_df = pd.read_csv(WINDOWS_PATH, parse_dates=["start", "end"])
    print(f"候選時間窗數量：{len(windows_df)}")

    # --------------------------------------
    # Top 3 時間窗分析
    # --------------------------------------
    
    per_top3_df, top3_overall = analyze_top3_by_total_logs(
        df=df,
        windows_df=windows_df,
        top_k=3,
        top_n_events=5,
    )

    for _, row in per_top3_df.iterrows():
        print(
            f"\n[Top {row['top_rank']}] "
            f"{row['start']} ~ {row['end']} "
            f"| total_logs: {row['total_logs']} "
            f"| 峰值: {row['peak_per_bucket']} "
            f"| 型態: {row['pattern']}"
        )
        print("  事件組成：", row["events_breakdown"])

    print("\n=== Top 3（依 total_logs）合併事件排行 ===")
    if not top3_overall.empty:
        print(top3_overall.head(10).to_string(index=False))
    else:
        print("沒有可分析的事件。")

    # --------------------------------------
    # 重複訊息分析
    # --------------------------------------

    repeated_msgs_df = collect_top3_repeated_messages(
        df=df,
        windows_df=windows_df,
        top_k=3,
        top_m_msgs=5,
    )

     # --------------------------------------
    # 輸出 CSV
    # --------------------------------------
    
    out1 = OUTPUT_DIR / "top3_windows.csv"
    out2 = OUTPUT_DIR / "top3_overall_events.csv"
    out3 = OUTPUT_DIR / "top3_repeated_messages.csv"

    per_top3_df.to_csv(out1, index=False, encoding="utf-8-sig")
    top3_overall.to_csv(out2, index=False, encoding="utf-8-sig")
    repeated_msgs_df.to_csv(out3, index=False, encoding="utf-8-sig")

    print("\n已成功輸出以下三個檔案：")
    print("1.", out1)
    print("2.", out2)
    print("3.", out3)