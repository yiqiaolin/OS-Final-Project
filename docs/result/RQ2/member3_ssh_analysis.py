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


def main():
    anomaly_path = resolve_input_file("anomaly_windows.csv")
    parsed_logs_path = resolve_input_file("parsed_logs.csv")

    anomaly_windows = []
    with open(anomaly_path, "r", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            anomaly_windows.append(row)
    anomaly_minute_set = {w["minute"] for w in anomaly_windows}

    ssh_logs = []
    ssh_by_date = Counter()
    ssh_by_hour = Counter()
    ssh_by_minute = Counter()

    with open(parsed_logs_path, "r", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            if row["event"] == "SSH Authentication Failure":
                date_str, hour_str, minute_str, dt = parse_time_info(row["timestamp"])
                row["date_str"] = date_str
                row["hour_str"] = hour_str
                row["minute_str"] = minute_str
                row["dt"] = dt
                ssh_logs.append(row)
                ssh_by_date[date_str] += 1
                ssh_by_hour[hour_str] += 1
                ssh_by_minute[minute_str] += 1

    # 計算相鄰兩筆 SSH 失敗的時間差
    valid_dts = [r["dt"] for r in ssh_logs if r["dt"] is not None]
    pairs = len(valid_dts) - 1
    le_10s = sum(1 for i in range(1, len(valid_dts)) if 0 <= (valid_dts[i] - valid_dts[i - 1]).total_seconds() <= 10)
    zero_s = sum(1 for i in range(1, len(valid_dts)) if (valid_dts[i] - valid_dts[i - 1]).total_seconds() == 0)
    in_aw_events = sum(c for m, c in ssh_by_minute.items() if m in anomaly_minute_set)

    out = [
        "=======================================================",
        "【成員 3】SSH 驗證失敗深度分析統計結果",
        "=======================================================",
        f"SSH 驗證失敗總筆數: {len(ssh_logs)} 筆",
        f"涵蓋不重複日期數: {len(ssh_by_date)} 天 | 活躍分鐘數: {len(ssh_by_minute)} 分鐘",
        f"平均每活躍分鐘失敗數: {len(ssh_logs)/len(ssh_by_minute):.2f} 筆/分",
        f"相鄰兩筆失敗間隔 <= 10 秒: {le_10s}/{pairs} 次 ({le_10s/pairs*100:.2f}%)",
        f"相鄰兩筆失敗同秒(0秒)連發: {zero_s}/{pairs} 次 ({zero_s/pairs*100:.2f}%)",
        f"落入全組 14 個 anomaly_windows 事件數: {in_aw_events} 筆 ({in_aw_events/len(ssh_logs)*100:.2f}%)",
        "\n--- SSH 失敗次數 Top 5 日期 ---"
    ]
    for d, c in ssh_by_date.most_common(5):
        out.append(f"  日期 {d}: {c} 筆 ({c/len(ssh_logs)*100:.2f}%)")

    out.append("\n--- SSH 失敗次數 24 小時分布 (00時 ~ 23時) ---")
    for h in [f"{i:02d}" for i in range(24)]:
        c = ssh_by_hour[h]
        out.append(f"  {h}:00 -> {c:4d} 筆 ({c/len(ssh_logs)*100:5.2f}%)")

    out.append("\n--- SSH 單分鐘最高密度 Top 5 時間窗 ---")
    for m, c in ssh_by_minute.most_common(5):
        in_aw = "[在 anomaly_windows 內]" if m in anomaly_minute_set else ""
        out.append(f"  分鐘 {m}: {c} 筆 ({c/len(ssh_logs)*100:.2f}%) {in_aw}")

    out.append("\n--- 代表性原始日誌片段 (02-05 18:17，已遮罩來源 IP) ---")
    for r in ssh_logs:
        if 24459 <= int(r["line_number"]) <= 24464:
            masked_msg = re.sub(r"rhost=(\d+\.\d+)\.\d+\.\d+", r"rhost=\1.xxx.xxx", r["message"])
            out.append(f"  [Line {r['line_number']}] {r['timestamp']} {r['process']}: {masked_msg}")

    results_path = os.path.join(BASE_DIR, "member3_ssh_results.txt")
    with open(results_path, "w", encoding="utf-8") as f:
        f.write("\n".join(out))

    # 輸出 Figure 1: SSH 24 小時分布圖
    hours = [f"{i:02d}" for i in range(24)]
    h_vals = [ssh_by_hour[h] for h in hours]
    max_h = max(h_vals) or 1
    svg1 = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="860" height="420" style="background:#ffffff;font-family:Arial,sans-serif;">',
        f'<text x="430" y="32" text-anchor="middle" font-size="18" font-weight="bold" fill="#1f2937">Figure 1: Hourly Distribution of SSH Authentication Failures (N = {len(ssh_logs)})</text>',
        '<line x1="70" y1="355" x2="830" y2="355" stroke="#374151" stroke-width="1.5"/>',
        '<line x1="70" y1="65" x2="70" y2="355" stroke="#374151" stroke-width="1.5"/>',
        '<text x="22" y="210" text-anchor="middle" font-size="13" fill="#374151" transform="rotate(-90 22,210)">Event Count (logs)</text>',
        '<text x="450" y="402" text-anchor="middle" font-size="13" fill="#374151">Hour of Day (00:00 - 23:59)</text>'
    ]
    for idx, (h, val) in enumerate(zip(hours, h_vals)):
        bar_h = (val / max_h) * 265
        x = 76 + idx * 31.4
        y = 355 - bar_h
        svg1.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="21" height="{bar_h:.1f}" fill="#2563eb" rx="2"/>')
        if val > 0:
            svg1.append(f'<text x="{x+10.5:.1f}" y="{y-5:.1f}" text-anchor="middle" font-size="10" fill="#1e3a8a">{val}</text>')
        svg1.append(f'<text x="{x+10.5:.1f}" y="373" text-anchor="middle" font-size="11" fill="#374151">{h}</text>')
    svg1.append('</svg>')
    with open(os.path.join(BASE_DIR, "fig1_ssh_hourly.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg1))

    print(f"[Member 3 Success] Generated member3_ssh_results.txt and fig1_ssh_hourly.svg in {BASE_DIR}")


if __name__ == "__main__":
    main()
