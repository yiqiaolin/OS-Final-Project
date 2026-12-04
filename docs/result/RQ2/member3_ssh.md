# RQ2（成員 3）：SSH 驗證失敗時間分布與短時反覆爆發分析

> **負責成員**：謝睿涵  
> **分析範圍**：Loghub Linux 系統日誌（`parsed_logs.csv` 共 25,549 筆成功解析紀錄）與全組異常時間視窗（`anomaly_windows.csv` 共 14 個分鐘視窗）

---

## 1. 研究目標與分析方法（Methodology）

本部分聚焦於外部連線認證異常，檢驗 `SSH Authentication Failure`（共 3,934 筆）是否呈現特定時段集中與短時間反覆失敗的特徵：

1. **多尺度時間粒度切分**：將日誌時間戳記正規化為「日期（`MM-DD`）」、「小時（`00`–`23`）」與「分鐘（`MM-DD HH:MM`）」，統計事件在巨觀（日／時）與微觀（分鐘）尺度的分布。
2. **短時間重複失敗間隔量測（Inter-event Interval, $\Delta t$）**：計算相鄰兩筆 SSH 驗證失敗紀錄的時間差 $\Delta t$，統計 $\Delta t = 0\text{ 秒}$（同秒連發）與 $\Delta t \le 10\text{ 秒}$ 的發生比例，以區分人工輸入錯誤與自動化暴力破解腳本。
3. **突發視窗對齊與隱私去識別化**：比對單分鐘失敗高峰與全組 `anomaly_windows.csv` 的重合度，並依隱私規範對代表性原始日誌中的外部來源 IP 進行局部遮罩處理（`211.154.xxx.xxx`）。

---

## 2. 實驗結果與數據發現（Results）

### 2.1 短時間高頻重複失敗特徵
* **高度自動化連續試探**：全資料集共記錄 **3,934 筆** SSH 驗證失敗事件，分散於 **177 個不同日期**與 **507 個活躍分鐘**，平均每個活躍分鐘發生 **7.76 筆**失敗。
* **秒級連發比例高達 87.06%**：在 3,933 組相鄰失敗事件間隔中，有 **3,424 次（87.06%）** 的時間差在 **10 秒以內**，其中更有 **2,121 次（53.93%）** 發生在 **同一秒內（$\Delta t = 0\text{ 秒}$）**，顯示攻擊端係透過自動化工具在單一連線或並行連線中連續發送認證請求。

### 2.2 日期與 24 小時時段集中現象
* **24 小時雙峰分布（見 Figure 1）**：SSH 驗證失敗並非僅發生於深夜，而是集中於**白天時段（`14:00` 達最高峰 289 筆，佔 7.35%；`10:00`–`16:00` 合計 1,577 筆，佔 40.09%）**以及**清晨時段（`04:00`–`07:00` 合計 884 筆，佔 22.47%，其中 `07:00` 達 275 筆）**，並於晚間 `21:00`–`22:00` 降至最低（合計 112 筆，僅佔 2.85%）。
* **特定日期集中**：在 177 個活躍日期中，前 5 大高峰日（`01-23` 146 筆、`07-10` 90 筆、`11-19` 89 筆、`10-15` 88 筆、`08-29` 85 筆）合計發生 498 筆，佔總失敗數的 **12.66%**。

![Figure 1: Hourly Distribution of SSH Authentication Failures](./fig1_ssh_hourly.svg)
> **Figure 1**：SSH 驗證失敗之 24 小時事件筆數分布圖（$N = 3,934$，單位：logs / hour）。

### 2.3 微觀分鐘級突發視窗與代表性原始日誌
* **主導全組異常視窗**：全組 `anomaly_windows.csv` 定義的 14 個高密度失敗視窗中，有 **13 個**由 SSH 驗證失敗構成（共涵蓋 **373 筆**事件，佔所有 SSH 失敗的 **9.48%**）。單分鐘最高密度出現在 `08-29 07:23`（單分鐘 **50 筆**），連同前一分鐘 `08-29 07:22`（**30 筆**），兩分鐘內即累計 80 筆驗證失敗。

| 排名 | 突發分鐘視窗 | SSH 失敗事件數 | 佔總 SSH 失敗比例 | 是否落入全組 `anomaly_windows.csv` |
| :---: | :---: | :---: | :---: | :---: |
| 1 | `08-29 07:23` | 50 筆 | 1.27% | 是（行 4339–4388） |
| 2 | `07-10 16:02` | 46 筆 | 1.17% | 是（行 2153–2198） |
| 3 | `10-15 15:50` | 40 筆 | 1.02% | 是（行 7056–7095） |
| 4 | `09-25 14:06` | 31 筆 | 0.79% | 是（行 5666–5696） |
| 5 | `08-29 07:22` | 30 筆 | 0.76% | 是（行 4309–4338） |

* **代表性原始日誌序列（異常視窗 `02-05 18:17`，單分鐘 20 筆失敗）**：
  ```text
  [Line 24459] Feb 05 18:17:26 sshd(pam_unix): authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=211.154.xxx.xxx  user=root
  [Line 24460] Feb 05 18:17:26 sshd(pam_unix): authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=211.154.xxx.xxx  user=root
  [Line 24461] Feb 05 18:17:27 sshd(pam_unix): authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=211.154.xxx.xxx  user=root
  [Line 24462] Feb 05 18:17:36 sshd(pam_unix): authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=211.154.xxx.xxx  user=root
  [Line 24463] Feb 05 18:17:36 sshd(pam_unix): authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=211.154.xxx.xxx  user=root
  [Line 24464] Feb 05 18:17:36 sshd(pam_unix): authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=211.154.xxx.xxx  user=root
  ```
  *序列解讀*：同一外部 IP 針對系統最高權限帳號 `root` 進行密集密碼猜測，在 1 秒內連續觸發 3 次 PAM 認證失敗紀錄。

---

## 3. 作業系統概念詮釋與限制（OS Interpretation & Limitations）

1. **Linux PAM 認證架構與日誌寫入機制**：當遠端用戶端透過 TCP Port 22 連線至 `sshd` 守護程序時，`sshd` 呼叫 **PAM（Pluggable Authentication Modules）** 模組（`sshd(pam_unix)`）驗證帳號與密碼。每次驗證失敗時，PAM 皆會透過 `syslog` 介面將包含來源主機（`rhost`）與目標帳號（`user`）的訊息寫入系統日誌，因此高併發字典攻擊會直接轉化為單分鐘數十筆的日誌尖峰。
2. **觀測限制（不將異常活動等同於系統入侵或當機）**：高密度 `authentication failure` 紀錄僅能證明系統面臨外部自動化掃描與認證子系統（`sshd` / PAM）負載升高，**無法單憑失敗紀錄斷定系統已遭成功入侵，亦不代表作業系統核心或服務發生當機**。
