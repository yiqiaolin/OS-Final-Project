import csv
import os
import re
from collections import Counter
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MONTH_MAP = {
    "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04",
    "May": "05", "Jun": "06", "Jul": "07", "Aug": "08",
    "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12"
}


def resolve_input_file(filename):
    search_dirs = [
        BASE_DIR,
        os.getcwd(),
        os.path.join(BASE_DIR, "..", ".."),
        os.path.join(BASE_DIR, "..", "..", ".."),
        os.path.join(BASE_DIR, "..", "..", "..", "linux_analysis"),
        os.path.join(os.getcwd(), "linux_analysis"),
    ]
    for d in search_dirs:
        candidate = os.path.abspath(os.path.join(d, filename))
        if os.path.exists(candidate):
            return candidate
    raise FileNotFoundError(f"Cannot locate {filename} in expected project directories.")


def parse_time_info(ts):
    parts = ts.split()
    if len(parts) < 3:
        return "unknown", "unknown", "unknown", None
    mm = MONTH_MAP.get(parts[0], "00")
    dd = parts[1].zfill(2)
    hh = parts[2][:2]
    hh_mm = parts[2][:5]
    try:
        dt = datetime.strptime(f"2005-{mm}-{dd} {parts[2]}", "%Y-%m-%d %H:%M:%S")
    except ValueError:
        dt = None
    return f"{mm}-{dd}", hh, f"{mm}-{dd} {hh_mm}", dt


def calc_concentration_metrics(total_n, by_minute, anomaly_minute_set):
    top5_c = sum(c for _, c in by_minute.most_common(5))
    top10_c = sum(c for _, c in by_minute.most_common(10))
    in_aw_c = sum(c for m, c in by_minute.items() if m in anomaly_minute_set)
    return (
        top5_c, top5_c / total_n * 100,
        top10_c, top10_c / total_n * 100,
        in_aw_c, in_aw_c / total_n * 100
    )


def main():
    anomaly_path = resolve_input_file("anomaly_windows.csv")
    parsed_logs_path = resolve_input_file("parsed_logs.csv")

    anomaly_windows = []
    with open(anomaly_path, "r", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            anomaly_windows.append(row)
    anomaly_minute_set = {w["minute"] for w in anomaly_windows}

    minute_total_counts = Counter()
    ssh_by_date = Counter()
    ssh_by_minute = Counter()
    ssh_total = 0

    oom_logs = []
    oom_by_date = Counter()
    oom_by_minute = Counter()
    oom_killed_procs = Counter()

    with open(parsed_logs_path, "r", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            date_str, hour_str, minute_str, dt = parse_time_info(row["timestamp"])
            row["date_str"] = date_str
            row["minute_str"] = minute_str
            row["dt"] = dt
            minute_total_counts[minute_str] += 1

            event = row["event"]
            msg_lower = row["message"].lower()

            # 統計 SSH 集中度基準（供與 OOM 比較）
            if event == "SSH Authentication Failure":
                ssh_total += 1
                ssh_by_date[date_str] += 1
                ssh_by_minute[minute_str] += 1

            # 成員 4 核心目標：純 OOM 記憶體不足事件
            if "out of memory" in msg_lower or "killed process" in msg_lower:
                oom_logs.append(row)
                oom_by_date[date_str] += 1
                oom_by_minute[minute_str] += 1
                m = re.search(r"killed process\s+\d+\s*\(([^)]+)\)", msg_lower)
                if m:
                    oom_killed_procs[m.group(1)] += 1

    # 計算 OOM 連續發生時間間隔
    valid_dts = [r["dt"] for r in oom_logs if r["dt"] is not None]
    pairs = len(valid_dts) - 1
    le_60s = sum(1 for i in range(1, len(valid_dts)) if 0 <= (valid_dts[i] - valid_dts[i - 1]).total_seconds() <= 60)
    le_10s = sum(1 for i in range(1, len(valid_dts)) if 0 <= (valid_dts[i] - valid_dts[i - 1]).total_seconds() <= 10)

    ssh_t5_c, ssh_t5_p, ssh_t10_c, ssh_t10_p, ssh_aw_c, ssh_aw_p = calc_concentration_metrics(
        ssh_total, ssh_by_minute, anomaly_minute_set
    )
    oom_t5_c, oom_t5_p, oom_t10_c, oom_t10_p, oom_aw_c, oom_aw_p = calc_concentration_metrics(
        len(oom_logs), oom_by_minute, anomaly_minute_set
    )

    out = [
        "=======================================================",
        "【成員 4】OOM 記憶體不足、高密度視窗與集中度比較結果",
        "=======================================================",
        f"純 OOM 事件總筆數: {len(oom_logs)} 筆",
        f"涵蓋不重複日期數: {len(oom_by_date)} 天 | 活躍分鐘數: {len(oom_by_minute)} 分鐘",
        f"平均每活躍分鐘 OOM 數: {len(oom_logs)/len(oom_by_minute):.2f} 筆/分",
        f"相鄰兩筆 OOM 間隔 <= 60 秒: {le_60s}/{pairs} 次 ({le_60s/pairs*100:.2f}%)",
        f"相鄰兩筆 OOM 間隔 <= 10 秒: {le_10s}/{pairs} 次 ({le_10s/pairs*100:.2f}%)",
        "\n--- 受 OOM Killer 終止的程序統計 (共 20 種) ---"
    ]
    for proc, c in oom_killed_procs.most_common():
        out.append(f"  程序 {proc:14s}: {c:4d} 次 ({c/len(oom_logs)*100:5.2f}%)")

    out.append("\n--- OOM 發生日期分布 Top 10 ---")
    for d, c in oom_by_date.most_common(10):
        out.append(f"  日期 {d}: {c} 筆 ({c/len(oom_logs)*100:.2f}%)")

    out.append("\n--- OOM 單分鐘最高密度 Top 5 時間窗 ---")
    for m, c in oom_by_minute.most_common(5):
        out.append(f"  分鐘 {m}: {c} 筆")

    out.append("\n--- 整體系統日誌「每分鐘總事件數」Top 5 高密度視窗 ---")
    for m, total_c in minute_total_counts.most_common(5):
        out.append(f"  分鐘 {m}: 總事件 {total_c} 筆 (OOM={oom_by_minute[m]}, SSH失敗={ssh_by_minute[m]})")

    out.append("\n--- SSH vs. OOM 時間集中度量化比較 ---")
    out.append(f"  [SSH 驗證失敗] 總數={ssh_total} | 活躍天數={len(ssh_by_date)} | 活躍分鐘={len(ssh_by_minute)} | Top5分鐘={ssh_t5_c}({ssh_t5_p:.2f}%) | Top10分鐘={ssh_t10_c}({ssh_t10_p:.2f}%) | 落入異常窗={ssh_aw_c}({ssh_aw_p:.2f}%)")
    out.append(f"  [OOM 記憶體不足] 總數={len(oom_logs)} | 活躍天數={len(oom_by_date)} | 活躍分鐘={len(oom_by_minute)} | Top5分鐘={oom_t5_c}({oom_t5_p:.2f}%) | Top10分鐘={oom_t10_c}({oom_t10_p:.2f}%) | 落入異常窗={oom_aw_c}({oom_aw_p:.2f}%)")

    out.append("\n--- 代表性原始日誌片段 (Dec 05 11:05~11:06 連鎖終止序列) ---")
    for r in oom_logs:
        if 20175 <= int(r["line_number"]) <= 20181:
            out.append(f"  [Line {r['line_number']}] {r['timestamp']} {r['process']}: {r['message']}")

    results_path = os.path.join(BASE_DIR, "member4_oom_results.txt")
    with open(results_path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))

    # 輸出 Figure 2: 受 OOM Killer 終止程序統計圖
    top_procs = oom_killed_procs.most_common(8)
    max_p = top_procs[0][1] if top_procs else 1
    svg2 = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="820" height="380" style="background:#ffffff;font-family:Arial,sans-serif;">',
        f'<text x="410" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="#1f2937">Figure 2: Processes Terminated by Linux OOM Killer (Total Kills = {len(oom_logs)})</text>',
        '<line x1="140" y1="60" x2="140" y2="330" stroke="#374151" stroke-width="1.5"/>',
        '<line x1="140" y1="330" x2="770" y2="330" stroke="#374151" stroke-width="1.5"/>',
        '<text x="455" y="365" text-anchor="middle" font-size="13" fill="#374151">Terminated Process Count (events)</text>'
    ]
    row_step = 260 / max(len(top_procs), 1)
    for idx, (proc, cnt) in enumerate(top_procs):
        bar_w = (cnt / max_p) * 540
        y = 68 + idx * row_step
        bh = min(24, row_step * 0.65)
        svg2.append(f'<text x="130" y="{y + bh*0.72:.1f}" text-anchor="end" font-size="13" font-weight="bold" fill="#1f2937">{proc}</text>')
        svg2.append(f'<rect x="140" y="{y:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" fill="#dc2626" rx="3"/>')
        svg2.append(f'<text x="{148 + bar_w:.1f}" y="{y + bh*0.72:.1f}" font-size="12" fill="#7f1d1d">{cnt} ({cnt/len(oom_logs)*100:.1f}%)</text>')
    svg2.append('</svg>')
    with open(os.path.join(BASE_DIR, "fig2_oom_processes.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg2))

    # 輸出 Figure 3: SSH vs. OOM 時間集中度比較圖
    metrics = ["Top 5 Peak Mins (%)", "Top 10 Peak Mins (%)", "In Anomaly Windows (%)"]
    ssh_m = [ssh_t5_p, ssh_t10_p, ssh_aw_p]
    oom_m = [oom_t5_p, oom_t10_p, oom_aw_p]
    max_m = max(ssh_m + oom_m + [10])
    svg3 = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="820" height="400" style="background:#ffffff;font-family:Arial,sans-serif;">',
        '<text x="410" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="#1f2937">Figure 3: Temporal Concentration Comparison (SSH Auth Failure vs. OOM)</text>',
        '<rect x="540" y="52" width="16" height="16" fill="#2563eb"/><text x="562" y="65" font-size="12" fill="#1f2937">SSH Auth Failure</text>',
        '<rect x="685" y="52" width="16" height="16" fill="#dc2626"/><text x="707" y="65" font-size="12" fill="#1f2937">OOM Events</text>',
        '<line x1="80" y1="335" x2="770" y2="335" stroke="#374151" stroke-width="1.5"/>',
        '<line x1="80" y1="80" x2="80" y2="335" stroke="#374151" stroke-width="1.5"/>',
        '<text x="25" y="210" text-anchor="middle" font-size="13" fill="#374151" transform="rotate(-90 25,210)">Percentage of Category Events (%)</text>'
    ]
    for idx, (label, sv, ov) in enumerate(zip(metrics, ssh_m, oom_m)):
        cx = 195 + idx * 220
        sh = (sv / max_m) * 230
        oh = (ov / max_m) * 230
        svg3.append(f'<rect x="{cx-48}" y="{335-sh:.1f}" width="42" height="{sh:.1f}" fill="#2563eb" rx="2"/>')
        svg3.append(f'<text x="{cx-27}" y="{329-sh:.1f}" text-anchor="middle" font-size="11" font-weight="bold" fill="#1e3a8a">{sv:.2f}%</text>')
        svg3.append(f'<rect x="{cx+6}" y="{335-oh:.1f}" width="42" height="{oh:.1f}" fill="#dc2626" rx="2"/>')
        svg3.append(f'<text x="{cx+27}" y="{329-oh:.1f}" text-anchor="middle" font-size="11" font-weight="bold" fill="#7f1d1d">{ov:.2f}%</text>')
        svg3.append(f'<text x="{cx}" y="358" text-anchor="middle" font-size="12" font-weight="bold" fill="#374151">{label}</text>')
    svg3.append('</svg>')
    with open(os.path.join(BASE_DIR, "fig3_ssh_vs_oom_concentration.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg3))

    print(f"[Member 4 Success] Generated member4_oom_results.txt, fig2_oom_processes.svg, and fig3_ssh_vs_oom_concentration.svg in {BASE_DIR}")


if __name__ == "__main__":
    main()
