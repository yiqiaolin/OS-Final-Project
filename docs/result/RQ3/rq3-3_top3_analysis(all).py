from pathlib import Path
import re
import pandas as pd

LOG_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<message>.*)$"
)
MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def load_logs_df(log_path: Path) -> pd.DataFrame:
    rows = []
    year = 2005
    prev_mon = None
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_num, raw in enumerate(f, start=1):
            m = LOG_PATTERN.match(raw.rstrip("\r\n"))
            if not m:
                continue
            mon = MONTH_MAP[m.group("month")]
            if prev_mon is not None and mon < prev_mon and (prev_mon - mon) >= 6:
                year += 1
            prev_mon = mon

            ts_str = f"{year}-{mon:02d}-{int(m.group('day')):02d} {m.group('time')}"
            msg = m.group("message")
            tmpl = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", msg)
            tmpl = re.sub(r"\b\d+\b", "<NUM>", tmpl)

            rows.append({
                "line_number": line_num,
                "timestamp": pd.to_datetime(ts_str),
                "process": m.group("proc"),
                "message": msg,
                "event_type": f"{m.group('proc')}: {tmpl}",
            })
    return pd.DataFrame(rows)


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
            f"\n================ Top {rank + 1}: {w['start']} ~ {w['end']} "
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
            print(f"  [{r['count']} 筆 / {r['pct_in_window']:.1f}%] ({r['process']}) {r['message']}")

        rep_rows.append(msg_counts)

    return pd.concat(rep_rows, ignore_index=True) if rep_rows else pd.DataFrame()


if __name__ == "__main__":
    base_dir = Path(__file__).resolve().parent

    # 請確認這兩個路徑與你電腦實際位置一致
    log_path = Path(r"C:/Users/User/Downloads/OS-Final-Project-main/OS-Final-Project-main/dataset/Linux.log")
    win_path = Path(r"C:/Users/User/Downloads/OS-Final-Project-main/rq3_3_candidate_windows.csv")

    df = load_logs_df(log_path)
    windows_df = pd.read_csv(win_path, parse_dates=["start", "end"])

    per_top3_df, top3_overall = analyze_top3_by_total_logs(
        df=df,
        windows_df=windows_df,
        top_k=3,
        top_n_events=5,
    )

    for _, row in per_top3_df.iterrows():
        print(
            f"\n[Top {row['top_rank']}] {row['start']} ~ {row['end']} "
            f"| total_logs: {row['total_logs']} | 峰值: {row['peak_per_bucket']} | 型態: {row['pattern']}"
        )
        print("  事件組成：", row["events_breakdown"])

    print("\n=== Top 3（依 total_logs）合併事件排行 ===")
    print(top3_overall.head(10).to_string(index=False))

    repeated_msgs_df = collect_top3_repeated_messages(
        df=df,
        windows_df=windows_df,
        top_k=3,
        top_m_msgs=5,
    )

    # 輸出三個 CSV 檔案（含 utf-8-sig 編碼，Excel 直接開啟中文不會亂碼）
    out1 = base_dir / "top3_windows.csv"
    out2 = base_dir / "top3_overall_events.csv"
    out3 = base_dir / "top3_repeated_messages.csv"

    per_top3_df.to_csv(out1, index=False, encoding="utf-8-sig")
    top3_overall.to_csv(out2, index=False, encoding="utf-8-sig")
    repeated_msgs_df.to_csv(out3, index=False, encoding="utf-8-sig")

    print("\n已成功輸出以下三個檔案：")
    print("1.", out1)
    print("2.", out2)
    print("3.", out3)