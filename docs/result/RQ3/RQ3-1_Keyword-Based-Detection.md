# RQ3-1：關鍵字偵測（Keyword-based Detection）

## 1. 研究目的

本研究使用關鍵字偵測方法，搜尋 Linux
系統日誌中與錯誤或異常相關的訊息，探討不同錯誤關鍵字的選擇，如何影響潛在異常事件的辨識結果。

本研究選擇三個關鍵字：`error`、`failed` 和
`failure`。透過比較各關鍵字的命中數量、重疊紀錄、獨有紀錄及代表性日誌內容，了解不同關鍵字的辨識差異，以及單純依靠關鍵字偵測的優勢與限制。

## 2. 研究方法

本研究以經過解析的 Linux 日誌資料作為分析對象，共計 25,549
筆紀錄。針對每筆日誌的 `message`
欄位，使用不區分大小寫的完整單字比對方式，分別搜尋 `error`、`failed` 和
`failure`。

完成搜尋後，統計各關鍵字的命中筆數、不同關鍵字之間的重疊紀錄、單一關鍵字的獨有紀錄，以及代表性日誌案例。本研究將關鍵字命中視為初步篩選依據，而非直接認定該紀錄代表系統故障或攻擊。

## 3. 分析結果

### 3.1 各關鍵字命中數量

  關鍵字                     命中日誌數量   占全部日誌比例
  ------------------------ -------------- ----------------
  `error`                              21          0.0822%
  `failed`                            116          0.4540%
  `failure`                         4,032         15.7814%
  **至少命中一種關鍵字**        **4,161**       **16.29%**

**圖 1　三種錯誤關鍵字的日誌命中數量比較**

![Figure 1 - Keyword Detection
Frequency](output/figure1_keyword_frequency.png)

`failure` 的命中數量最高，共找到 4,032 筆紀錄；`failed` 找到 116 筆，而
`error` 僅找到 21
筆。這表示不同錯誤關鍵字的選擇會明顯影響搜尋結果的數量。

### 3.2 關鍵字重疊與獨有結果

  命中組合                  日誌數量
  ---------------------- -----------
  僅 `error`                      21
  僅 `failed`                    108
  僅 `failure`                 4,024
  `failed` + `failure`             8
  `error` + `failed`               0
  `error` + `failure`              0
  三者皆命中                       0
  **總計**                 **4,161**

**圖 2　三種關鍵字的重疊與獨有命中結果**

![Figure 2 - Keyword Overlap and Unique
Matches](output/figure2_keyword_overlap.png)

`error` 找到的 21 筆紀錄全部為獨有結果；`failed` 有 108 筆獨有紀錄，另有
8 筆與 `failure` 重疊；`failure` 有 4,024
筆獨有紀錄。三種關鍵字並非完全找到相同的日誌，實際辨識結果具有明顯差異。

### 3.3 代表性日誌案例

| 關鍵字 | Process | 代表性日誌內容 | 出現次數 |
|---|---|---|---:|
| `error` | `rpc.statd` | `gethostbyname error for ...`（含特殊格式字串） | 20 |
| `error` | `rsyncd` | `rsync protocol data stream error` | 1 |
| `failed` | `klogind` | `Kerberos authentication failed` | 25 |
| `failed` | `klogind` | `Authentication failed ... Software caused connection abort` | 15 |
| `failed` | `xinetd` | `bind failed (Address already in use)` | 8 |
| `failed` | `mdmpd` | `mdmpd failed` | 8 |
| `failed` | `xinetd` | `Service telnet failed to start and is deactivated` | 8 |
| `failed` | `kernel` | `cdrom: open failed` | 8 |
| `failed` | `kernel` | `register_security failed` | 8 |
| `failure` | `sshd(pam_unix)` | `SSH/PAM authentication failure` | 3,923* |
| `failure` | `kernel` | `httpd: page allocation failure` | 44 |

註：* 3,923 為 `sshd(pam_unix)` Process 的紀錄數量，不代表單一日誌模板出現 3,923 次。

**`error`：** 共找到 21 筆紀錄，其中 20 筆來自 `rpc.statd`，訊息包含
`%8x`、`%hn` 及大量 `\220`
字元等特殊格式字串，具有可疑特徵，值得進一步調查，但僅憑日誌內容無法確認攻擊是否成功。另有一筆來自
`rsyncd`，內容為 rsync 傳輸協定錯誤。

**`failed`：** 共找到 116 筆紀錄，事件類型較分散，包含 Kerberos
認證失敗、Telnet
服務啟動失敗、埠口綁定失敗，以及核心裝置開啟和安全框架註冊失敗等情況。

**`failure`：** 共找到 4,032 筆紀錄，其中 3,923 筆來自
`sshd(pam_unix)`，主要與 SSH/PAM 認證失敗有關。此外，還包含 44 筆
`httpd: page allocation failure`
的核心日誌，反映記憶體頁面配置相關問題。3,923 筆為該 Process
的命中總數，並非單一日誌模板的數量。

### 3.4 關鍵字偵測的判斷限制

相同的錯誤字詞可能出現在不同情境中，因此命中關鍵字不代表該事件一定異常。例如，SSH
認證失敗可能是使用者輸入錯誤密碼，也可能需要進一步調查是否存在異常登入活動；服務啟動失敗可能與設定錯誤、埠口衝突或資源問題有關，不一定代表系統整體故障。

因此，關鍵字偵測適合用來初步篩選值得關注的日誌，但仍需要搭配事件內容、發生時間及系統背景進行判斷。

## 4. 討論

本次分析顯示，關鍵字選擇會影響潛在異常事件的辨識數量及事件類型。`failure`
找到最多紀錄，但大量紀錄集中於 SSH/PAM 認證失敗；`failed`
命中數量較少，但涵蓋認證、服務、裝置及核心等不同類型；`error`
命中數量最少，仍找到具有可疑特徵的 `rpc.statd` 日誌。

整體而言，單一關鍵字無法完整涵蓋所有潛在異常事件。不同關鍵字具有不同的辨識範圍，結合多種關鍵字能增加初步篩選的涵蓋範圍。

## 5. 研究限制

1.  **關鍵字涵蓋範圍有限：** 僅使用 `error`、`failed` 和 `failure`
    三種關鍵字，可能遺漏使用其他文字描述的系統異常事件。
2.  **語意判斷有限：**
    關鍵字命中不代表事件一定異常，仍需依據日誌上下文進行判斷。
3.  **缺乏異常標記：**
    資料集沒有提供足以驗證每筆命中紀錄是否為真正異常的完整標籤，因此無法直接計算偵測準確率、精確率或召回率。
4.  **日誌筆數不等於事件次數：**
    同一類事件可能在多筆日誌中重複出現，因此本研究的統計單位為日誌紀錄，而非獨立事件數量。

## 6. 小結

本研究比較 `error`、`failed` 和 `failure` 三種錯誤關鍵字在 Linux
日誌中的辨識結果，發現不同關鍵字在命中數量、獨有紀錄及事件類型上具有明顯差異。`failure`
命中數量最多，`failed` 涵蓋多種系統與服務問題，而 `error`
雖然命中數量最少，仍能找到值得進一步調查的可疑日誌。

因此，關鍵字偵測具有簡單、容易實作及適合初步篩選的優點，但也受到關鍵字選擇及語意判斷能力的限制，無法單獨作為確認系統異常的依據。
