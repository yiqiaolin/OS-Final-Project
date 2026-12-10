# RQ3-4：Integration and Comparison of Three Detection Methods

## 1. Research Objective

本分析旨在整合前三種日誌偵測方法，比較不同偵測策略的結果與互補性。

前三種方法分別從日誌內容、作業系統語意及時間分布進行分析：

1. **RQ3-1 Keyword-based Detection**：透過 `error`、`failed`、`failure` 三個關鍵字搜尋可能值得注意的日誌。
2. **RQ3-2 OS-Semantic Rule-based Detection**：根據作業系統事件特徵，辨識 OOM Killer、SSH/PAM Authentication Failure 及 rpc.statd 特殊日誌。
3. **RQ3-3 Temporal Density-based Detection**：分析單位時間內的日誌數量，找出高密度時間區間。

本分析透過逐筆比對三種方法的偵測結果，探討各方法的偵測範圍、共同偵測情形，以及各自能額外辨識的日誌。

## 2. Integration Methodology

### 2.1 Data Sources

本次整合使用前三種分析所產生的結果：

| Detection Method | Data Source |
|---|---|
| RQ3-1 | `keyword_matches.csv` |
| RQ3-2 | `parsed_logs.csv`、`invalid_utf8_logs.csv` |
| RQ3-3 | `rq3_3_temporal_burst_results.csv` |

RQ3-2 依照原先定義的三項語意規則重新建立逐筆偵測結果：

- OOM Killer：符合 `Out of Memory: Killed process`。
- SSH/PAM Authentication Failure：Process 包含 `sshd`，且 Message 包含 `authentication failure`。
- rpc.statd Special Logs：來自 `invalid_utf8_logs.csv` 的特殊日誌。

三項規則取聯集，以避免同一筆日誌重複計算。

### 2.2 Record Matching

為了準確比較三種方法，本研究使用原始日誌的 `line_number` 作為資料識別依據。

每筆日誌分別標記是否被 RQ3-1、RQ3-2 及 RQ3-3 偵測，再依照三種方法的標記結果計算交集與獨立偵測數量。

### 2.3 Data Quality Verification

整合前先檢查各資料來源的筆數與重複行號：

| Data Source | Records | Duplicate Line Numbers |
|---|---:|---:|
| Parsed Logs | 25,549 | 0 |
| Invalid UTF-8 Logs | 20 | 0 |
| Keyword Matches | 4,161 | 0 |
| Temporal Burst Results | 9,125 | 0 |

四份資料均未發現重複行號，降低了因重複資料而影響交集計算的可能性。

## 3. Detection Results

### 3.1 Detection Records by Method

三種方法的偵測結果如下：

| Detection Method | Detected Records | Percentage of All Logs |
|---|---:|---:|
| RQ3-1 Keyword-based | 4,161 | 16.29% |
| RQ3-2 OS-Semantic Rule-based | 14,358 | 56.20% |
| RQ3-3 Temporal Density-based | 9,125 | 35.72% |

*Note: Percentages are calculated using 25,549 parsed log records as the denominator. The results overlap and therefore cannot be added directly.*

RQ3-2 的偵測筆數最多，共 14,358 筆，占全部日誌約 56.20%。這表示根據作業系統事件特徵所建立的規則，能辨識出大量單純關鍵字搜尋無法完整涵蓋的日誌。

RQ3-3 則偵測到 9,125 筆日誌，顯示時間密度分析能從日誌的時間分布補充其他方法的偵測結果。

**Figure 1. Detection Records by Method**

![Detection Records by Method](output/integration_figure1_method_comparison.png)

### 3.2 Pairwise and Three-way Overlap

為了比較不同方法之間的共同偵測情形，本研究計算兩兩交集及三種方法的共同交集。

| Comparison | Commonly Detected Records |
|---|---:|
| RQ3-1 ∩ RQ3-2 | 3,943 |
| RQ3-1 ∩ RQ3-3 | 1,256 |
| RQ3-2 ∩ RQ3-3 | 1,151 |
| RQ3-1 ∩ RQ3-2 ∩ RQ3-3 | 1,068 |

其中，三種方法共同偵測到 1,068 筆日誌，代表這些紀錄同時符合關鍵字、作業系統語意規則及時間密度條件。

### 3.3 Exclusive Detection Regions

為了進一步分析各方法的獨立貢獻，本研究將偵測結果劃分為七種互斥區域。

| Detection Combination | Records |
|---|---:|
| Only RQ3-1 | 30 |
| Only RQ3-2 | 10,332 |
| Only RQ3-3 | 7,786 |
| RQ3-1 + RQ3-2 only | 2,875 |
| RQ3-1 + RQ3-3 only | 188 |
| RQ3-2 + RQ3-3 only | 83 |
| All Three Methods | 1,068 |
| **Total Union** | **22,362** |

**Figure 2. Exclusive Detection Regions**

![Exclusive Detection Regions](output/integration_figure2_overlap_regions.png)

結果顯示：

- RQ3-1 單獨偵測到 30 筆日誌。
- RQ3-2 單獨偵測到 10,332 筆日誌。
- RQ3-3 單獨偵測到 7,786 筆日誌。

其中，RQ3-2 與 RQ3-3 都具有相當數量的獨立偵測結果，顯示這兩種方法能補充關鍵字搜尋未涵蓋的日誌。

## 4. Discussion

### 4.1 Contribution of OS-Semantic Detection

RQ3-2 的獨立偵測數量為 10,332 筆，是三種方法中最多的。

這顯示只依靠 `error`、`failed`、`failure` 等文字關鍵字，可能無法辨識所有值得注意的作業系統事件。

例如，OOM Killer 日誌具有明確的系統資源管理意義，但不一定包含上述三個關鍵字。因此，透過作業系統語意規則，可以補足單純文字搜尋的限制。

### 4.2 Contribution of Temporal Density Detection

RQ3-3 單獨偵測到 7,786 筆日誌。

這些紀錄未被另外兩種方法標記，但出現在設定條件所辨識的高密度時間區間中。

因此，時間密度分析能從日誌出現的頻率與時間分布，提供不同於文字內容的觀察角度。

不過，高密度日誌也可能來自正常的系統活動，不能直接將其視為異常或攻擊。

### 4.3 Complementarity of Three Methods

三種方法的偵測結果並不完全相同。RQ3-1 著重文字關鍵字，RQ3-2 著重作業系統事件語意，而 RQ3-3 著重時間密度。

三種方法共同偵測到 1,068 筆紀錄，但也各自具有獨立偵測結果。

這表示不同偵測方法能觀察日誌的不同特徵，整合多種策略可以擴大潛在異常日誌的涵蓋範圍。

## 5. Conclusion

本研究整合三種日誌偵測方法後，共涵蓋 22,362 筆不同的日誌紀錄，占全部 25,549 筆日誌約 87.53%。

其中，RQ3-2 的獨立偵測結果最多，RQ3-3 也提供了大量額外的時間密度偵測結果。這說明作業系統語意分析與時間密度分析能補充單純關鍵字搜尋的不足。

整體而言，三種方法分別從不同角度分析系統日誌，具有互補性。透過整合多種偵測策略，可以更完整地找出值得進一步檢查的日誌紀錄。

然而，本研究的偵測結果僅代表符合各方法設定條件的日誌，不代表所有紀錄都已被確認為異常事件或攻擊。因此，仍需要進一步分析事件內容、系統背景及實際發生情境，才能確認其異常性。

## 6. Limitations

1. **Keyword-based Detection**：偵測結果受到關鍵字選擇影響，可能遺漏不包含指定關鍵字的事件。
2. **OS-Semantic Rule-based Detection**：偵測範圍取決於事先定義的事件規則，未涵蓋的事件類型可能無法被辨識。
3. **Temporal Density-based Detection**：時間窗口與密度門檻會影響偵測結果，高密度不一定代表異常。
4. **Log Record Interpretation**：日誌紀錄數量不等於獨立事件數量，也不代表已確認的攻擊數量。
5. **Detection Coverage**：本研究統計的是符合偵測條件的日誌，並未透過完整的人工標註資料計算實際偵測率、精確率或召回率。

## 7. Reproducibility

整合分析程式：

`docs/result/RQ3/RQ3_Integration.py`

執行方式：

```bash
./.venv/bin/python docs/result/RQ3/RQ3_Integration.py
```

輸出結果位於：

`docs/result/RQ3/output/`

包含：

- `integration_method_summary.csv`
- `integration_overlap_summary.csv`
- `integration_venn_regions.csv`
- `integration_detection_details.csv`
- `integration_figure1_method_comparison.png`
- `integration_figure2_overlap_regions.png`

本程式以原始日誌行號進行逐筆比對，並輸出各方法的偵測標記、交集統計及視覺化結果，以利重現與後續分析。
