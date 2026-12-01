# RQ3-2｜OS-Semantic Rule-based Detection
## 結合作業系統語意的規則式異常事件偵測

## 1. 研究問題與目的

**研究問題：** 結合作業系統語意的規則式偵測，相較於單純關鍵字搜尋，能辨識出哪些額外的潛在異常事件？

RQ3-1 使用 `error`、`failed` 和 `failure` 三個關鍵字搜尋日誌。本研究進一步根據 Linux 日誌內容及作業系統背景知識，設計語意規則，並與關鍵字搜尋結果比較。研究重點在於確認關鍵字搜尋是否漏掉具有作業系統意義的事件，以及語意規則能否提供更明確的事件分類。

## 2. 資料與方法

本研究使用解析後的 Linux 日誌資料，共 **25,549 筆紀錄**。以 `line_number` 作為每筆日誌的識別依據，將語意規則找到的紀錄與 RQ3-1 的關鍵字搜尋結果逐筆比對。

### 2.1 OS 語意規則

| 事件類型 | 偵測條件 | 作業系統意義 |
|---|---|---|
| OOM Killer | 訊息包含 `Out of Memory: Killed process` | 系統因記憶體不足而終止程序 |
| SSH/PAM Authentication Failure | Process 包含 `sshd`，且訊息包含 `authentication failure` | SSH/PAM 使用者認證失敗 |
| rpc.statd Special Logs | 從特殊編碼紀錄中篩選出的 rpc.statd 日誌 | 包含特殊格式字串及異常位元組的可疑紀錄 |

### 2.2 比較方式

將每種語意規則找到的日誌紀錄，與 RQ3-1 的關鍵字搜尋結果比較：

- **Keyword Matched：** 同一筆日誌至少命中 `error`、`failed`、`failure` 其中一個關鍵字。
- **Keyword Missed：** 該筆日誌未命中上述任何一個關鍵字。

本研究統計的是日誌紀錄數量，不代表去重後的實際事件數或攻擊次數。

## 3. 實驗結果

### 3.1 語意規則與關鍵字偵測比較

| 語意規則 | 語意規則命中 | 關鍵字有捕捉 | 關鍵字漏掉 |
|---|---:|---:|---:|
| OOM Killer | 10,404 | 0 | 10,404 |
| SSH/PAM Authentication Failure | 3,934 | 3,923 | 11 |
| rpc.statd Special Logs | 20 | 20 | 0 |

結果顯示，OOM Killer 是本研究中最明顯的關鍵字偵測盲點；SSH/PAM 有少量紀錄因訊息格式而未被關鍵字捕捉；rpc.statd 特殊紀錄雖然全部命中 `error`，仍需要進一步的語意解釋。

> 注意：上表各事件類別分別統計，不能將各列數字直接視為整份資料集的唯一紀錄數。

### 3.2 Figure 1：三種 OS 語意規則的偵測數量

![RQ3-2 Semantic Rule Detection](output/figure1_semantic_detection.png)

圖 1 比較三種語意規則的命中數量。OOM Killer 共 10,404 筆，SSH/PAM Authentication Failure 共 3,934 筆，rpc.statd Special Logs 共 20 筆。不同事件的紀錄數量差距明顯。

### 3.3 Figure 2：關鍵字偵測與語意規則比較

![RQ3-2 Keyword Detection Comparison](output/figure2_keyword_comparison.png)

圖 2 顯示每種語意規則找到的紀錄中，有多少筆同時被關鍵字搜尋捕捉，以及有多少筆被關鍵字搜尋漏掉。OOM Killer 的 10,404 筆全部未命中三個關鍵字；SSH/PAM 有 11 筆未命中；rpc.statd 的 20 筆全部命中 `error`。

### 3.4 OOM Killer：關鍵字搜尋未辨識的系統事件

本研究找到 10,404 筆包含 `Out of Memory: Killed process` 的日誌紀錄，但這些紀錄完全沒有命中 `error`、`failed` 或 `failure`。

OOM Killer 是 Linux 在系統記憶體不足時使用的機制。當系統面臨記憶體壓力，核心可能選擇終止某些程序，以釋放記憶體資源。因此，即使日誌沒有出現一般錯誤關鍵字，仍可能代表重要的系統資源異常。

此結果說明，單純依賴關鍵字搜尋可能忽略具有重要作業系統意義的事件，而根據特定系統訊息設計的語意規則，能補足這項不足。

### 3.5 SSH/PAM Authentication Failure：訊息格式造成的漏判

本研究共辨識出 3,934 筆 SSH/PAM 認證失敗紀錄，其中 3,923 筆被 `failure` 關鍵字捕捉，另外 11 筆未被捕捉。

進一步檢查這 11 筆紀錄後，發現其訊息使用複數形式，例如：

```text
7 more authentication failures; ...
6 more authentication failures; ...
```

RQ3-1 的關鍵字搜尋條件使用完整單字 `failure`，因此沒有匹配 `failures`。相較之下，根據 SSH/PAM 程序及認證失敗訊息設計的語意規則，仍能辨識這些紀錄。

另外，訊息中的 `7 more` 或 `6 more` 表示日誌彙總了更多次認證失敗。因此，3,934 是日誌紀錄數量，不應直接解讀為實際登入失敗次數。

### 3.6 rpc.statd Special Logs：關鍵字命中與語意解釋

本研究從特殊編碼紀錄中找到 20 筆 rpc.statd 日誌。這些紀錄包含 `%8x`、`%62716x`、`%hn`、`%51859x` 等特殊格式字串，以及大量特殊位元組。

這 20 筆紀錄全部命中 `error`，因此並非關鍵字搜尋完全漏掉的事件。然而，單純搜尋 `error` 無法解釋這些特殊字串及位元組所呈現的可疑特徵。

這些內容具有格式字串攻擊（Format String Attack）相關特徵，但僅憑目前日誌資料，無法證明攻擊成功或系統確實遭到入侵。此案例顯示，語意分析除了尋找紀錄，也能結合日誌內容與安全背景，提供比單純關鍵字搜尋更深入的解釋。

## 4. 討論

根據三種事件的比較，可以觀察到 OS 語意規則式偵測具有以下特點：

1. **補足關鍵字偵測的盲點：** OOM Killer 的 10,404 筆紀錄完全未被三種關鍵字捕捉，但能透過特定系統事件訊息辨識。
2. **降低訊息格式造成的漏判：** SSH/PAM 的 11 筆漏判紀錄使用 `failures` 複數形式，語意規則仍能辨識其認證失敗事件。
3. **提供更明確的事件解釋：** rpc.statd 的特殊紀錄雖然已被 `error` 捕捉，但語意分析能進一步指出其特殊格式字串與異常位元組特徵。

語意規則也有其限制。規則需要依賴對作業系統事件的理解，並根據日誌格式設計條件。如果日誌格式改變，原有規則可能無法完整辨識。此外，符合規則的紀錄只能視為潛在異常事件，不能直接證明系統發生攻擊或故障。

## 5. 結論

本研究比較單純關鍵字搜尋與結合作業系統語意的規則式偵測，發現兩種方法各有不同用途。

關鍵字搜尋適合快速篩選包含特定錯誤字詞的日誌，但可能因缺少指定關鍵字或訊息格式差異而漏掉重要事件。OS 語意規則則能根據系統事件特徵辨識日誌，例如 OOM Killer 的記憶體不足事件，以及使用複數形式 `failures` 的 SSH/PAM 認證失敗紀錄。

因此，結合關鍵字搜尋與 OS 語意規則，能提供更完整的潛在異常事件辨識方式，也能讓日誌分析結果具有更明確的作業系統意義。

## 6. 研究限制

- 本研究統計的是日誌紀錄數量，不等於實際事件或攻擊次數。
- OOM Killer 的規則依賴特定訊息格式，無法保證涵蓋所有記憶體不足事件。
- SSH/PAM 認證失敗紀錄不代表一定存在惡意攻擊。
- rpc.statd 特殊紀錄具有可疑特徵，但無法僅憑日誌確認攻擊是否成功。
- 本研究使用固定規則進行辨識，可能受到日誌格式及資料集特性的限制。

## 7. 可重現性與檔案

分析程式：

- `docs/result/RQ3/RQ3_2_semantic_detection.py`
- `docs/result/RQ3/RQ3_2_visualization.py`

統計輸出：

- `docs/result/RQ3/output/semantic_detection_summary.csv`

圖表：

- `docs/result/RQ3/output/figure1_semantic_detection.png`
- `docs/result/RQ3/output/figure2_keyword_comparison.png`

本報告中的圖表路徑以報告檔放在 `docs/result/RQ3/` 為前提。
