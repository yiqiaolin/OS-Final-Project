
from pathlib import Path
import csv
import re

# ==============================
# 1. 設定檔案路徑
# ==============================

BASE_DIR = Path(__file__).resolve().parent.parent

input_file = BASE_DIR / "dataset" / "Linux.log"
output_file = BASE_DIR / "linux_analysis" / "invalid_utf8_logs.csv"

# 自動建立輸出資料夾
output_file.parent.mkdir(parents=True, exist_ok=True)

# ==============================
# 2. 設定日誌格式
# ==============================

pattern = re.compile(
    r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+(.+?):\s*(.*)$"
)

rows = []

# ==============================
# 3. 讀取並檢查 Linux.log
# ==============================

with input_file.open("rb") as file:
    for line_number, raw_line in enumerate(file, 1):

        try:
            raw_line.decode("utf-8")
            continue

        except UnicodeDecodeError:
            pass

        # 保留無效位元組的十六進位表示
        text = raw_line.decode(
            "utf-8", errors="backslashreplace"
        ).strip()

        match = pattern.match(text)

        timestamp = match.group(1) if match else ""
        process = match.group(2) if match else ""
        message = match.group(3) if match else text

        # 找出無法解碼的位元組
        invalid_bytes = re.findall(
            r"\\x[0-9a-fA-F]{2}", text
        )

        # 儲存結果
        rows.append({
            "line_number": line_number,
            "timestamp": timestamp,
            "process": process,
            "message": message,
            "invalid_bytes": " ".join(invalid_bytes),
            "invalid_byte_count": len(invalid_bytes)
        })

# ==============================
# 4. 輸出 CSV
# ==============================

with output_file.open(
    "w", newline="", encoding="utf-8-sig"
) as file:

    writer = csv.DictWriter(
        file,
        fieldnames=[
            "line_number",
            "timestamp",
            "process",
            "message",
            "invalid_bytes",
            "invalid_byte_count"
        ]
    )

    writer.writeheader()
    writer.writerows(rows)

# ==============================
# 5. 顯示執行結果
# ==============================

print(f"完成！共找到 {len(rows)} 筆含無效 UTF-8 的日誌")
print(f"已輸出：{output_file}")
