# Member 2 — RQ1: Message Template Frequency and Unparsed Log Analysis

## 1. Research Objective

This analysis investigates the frequency and temporal distribution of Linux system log message templates. It also examines records that could not be parsed by the original log parsing process.

The objectives are:

1. Identify frequently occurring Linux log message templates.
2. Examine the daily frequency patterns of important message templates.
3. Classify unparsed log records and understand why they do not match the standard parsing format.
4. Interpret the findings in the context of Linux system operations.

## 2. Dataset Overview

The analysis uses the parsed and unparsed Linux log data provided in the project.

| Item | Result |
|---|---:|
| Total log lines | 25,567 |
| Successfully parsed records | 25,549 |
| Unparsed records | 18 |
| Process-template pairs | 1,148 |

The parsing success rate is approximately 99.93%.

The original timestamps do not contain a year. Therefore, temporal analysis uses the available month, day, and time information.

## 3. Methodology

### 3.1 Message Template Frequency

The parsed log records are grouped by process and message template. The frequency of each process-template pair is calculated to identify frequently occurring system messages.

The analysis focuses on the top 15 frequent message templates and examines their possible relationships with Linux system activities.

### 3.2 Unparsed Log Classification

The 18 unparsed records are examined using rule-based text matching.

Two categories are identified:

- Repeated Message Summary: Records indicating that a previous message was repeated multiple times.
- Process Exit: Records indicating that a process exited after receiving a signal.

The classification rules identify the two patterns using regular expressions.

### 3.3 Daily Template Time-Series Analysis

The three most frequent message templates are selected and grouped by month and day.

Their daily occurrence counts are visualized using a line chart to compare temporal patterns.

The three selected templates are:

1. `Out of Memory: Killed process <NUM> (httpd).`
2. SSH authentication failure messages.
3. `Out of Memory: Killed process <NUM> (python).`

## 4. Message Template Frequency Results

### Top 15 Most Frequent Linux Log Message Templates

| Rank | Process | Message Template | Count | Percentage |
|---:|---|---|---:|---:|
| 1 | kernel | Out of Memory: Killed process &lt;NUM&gt; (httpd). | 8,903 | 34.85% |
| 2 | sshd(pam_unix) | authentication failure; logname= uid=&lt;NUM&gt; euid=&lt;NUM&gt; tty=NODEVssh ruser= rhost=&lt;IP&gt; user=root | 1,597 | 6.25% |
| 3 | kernel | Out of Memory: Killed process &lt;NUM&gt; (python). | 1,153 | 4.51% |
| 4 | sshd(pam_unix) | check pass; user unknown | 888 | 3.48% |
| 5 | sshd(pam_unix) | authentication failure; logname= uid=&lt;NUM&gt; euid=&lt;NUM&gt; tty=NODEVssh ruser= rhost=&lt;IP&gt; | 452 | 1.77% |
| 6 | sshd(pam_unix) | authentication failure; logname= uid=&lt;NUM&gt; euid=&lt;NUM&gt; tty=NODEVssh ruser= rhost=&lt;IP&gt; user=test | 242 | 0.95% |
| 7 | su(pam_unix) | session opened for user news by (uid=&lt;NUM&gt;) | 231 | 0.90% |
| 8 | su(pam_unix) | session opened for user cyrus by (uid=&lt;NUM&gt;) | 231 | 0.90% |
| 9 | su(pam_unix) | session closed for user news | 231 | 0.90% |
| 10 | su(pam_unix) | session closed for user cyrus | 231 | 0.90% |
| 11 | logrotate | ALERT exited abnormally with [&lt;NUM&gt;] | 231 | 0.90% |
| 12 | kernel | Out of Memory: Killed process &lt;NUM&gt; (sendmail). | 230 | 0.90% |
| 13 | ftpd | connection from &lt;IP&gt; (dslb-&lt;NUM&gt;-&lt;NUM&gt;-&lt;NUM&gt;-&lt;NUM&gt;.pools.arcor-ip.net) at Sat Nov &lt;NUM&gt; &lt;NUM&gt;:&lt;NUM&gt;:&lt;NUM&gt; &lt;NUM&gt; | 189 | 0.74% |
| 14 | named | listening on IPv4 interface eth0:&lt;NUM&gt;, &lt;IP&gt;#&lt;NUM&gt; | 176 | 0.69% |
| 15 | kernel | [&lt;&lt;NUM&gt;&gt;] do_page_fault+&lt;HEX&gt;/&lt;HEX&gt; | 175 | 0.68% |

*Note: Percentages are calculated using 25,549 successfully parsed log records as the denominator.*

The most frequent template is:

`Out of Memory: Killed process <NUM> (httpd).`

It appears 8,903 times, accounting for approximately 34.85% of all successfully parsed records.

The other two templates selected for temporal analysis are:

| Message Template | Frequency |
|---|---:|
| OOM - httpd | 8,903 |
| SSH Authentication Failure | 1,597 |
| OOM - python | 1,153 |

The results show that memory-related messages are prominent in the dataset. In particular, the `httpd` OOM template accounts for a substantial proportion of parsed records.

An OOM (Out of Memory) message indicates that the Linux kernel terminated a process in response to memory pressure. Such records are relevant to understanding memory management and system resource availability.

## 5. Unparsed Log Analysis

A total of 18 records could not be parsed using the standard log format.

The classification results are:

| Category | Count | Percentage |
|---|---:|---:|
| Repeated Message Summary | 13 | 72.22% |
| Process Exit | 5 | 27.78% |
| **Total** | **18** | **100%** |

### 5.1 Repeated Message Summary

Thirteen records contain messages such as `last message repeated N times`.

These records summarize repeated messages rather than representing ordinary individual log entries. Their structure differs from the standard log format and therefore requires separate handling.

### 5.2 Process Exit

Five records contain messages such as `exiting on signal 15`.

These messages describe process termination after receiving a signal. They do not follow the same structure as ordinary timestamped process messages.

### 5.3 Interpretation

The unparsed records are not necessarily meaningless or invalid data. They contain useful system information but use different message structures.

This demonstrates that log parsing rules should account for special message formats instead of assuming that every log entry follows one standard structure.

## 6. Daily Frequency of the Top Three Templates

**Figure 2. Daily Frequency of Top 3 Linux Log Templates**

![Figure 2. Daily Frequency of Top 3 Linux Log Templates](Member2_fig2_template_daily_trend.png)

*The figure shows the daily occurrence counts of the three most frequent message templates. The year is not provided in the original timestamps.*

The daily time-series analysis reveals different temporal patterns among the three selected templates.

- **OOM - httpd:** Several pronounced peaks appear between November and early December. The largest daily count exceeds 1,600 records.
- **SSH Authentication Failure:** The records are distributed across a wider range of dates, with several smaller increases.
- **OOM - python:** The messages show periods of concentration, particularly around late November and early December.

These observations suggest that memory-related log messages are concentrated in particular periods rather than being evenly distributed throughout the dataset.

The daily distribution also shows that different process-related events may exhibit different temporal patterns.

The chart describes observed log frequencies only. It does not independently establish the underlying cause of memory pressure or authentication failures.

## 7. Operating-System Interpretation

### 7.1 Linux Memory Management

The OOM messages indicate that the Linux kernel terminated processes when the system encountered memory pressure.

The high frequency of OOM-related messages suggests that memory-resource management is an important characteristic of this dataset.

The difference between `httpd` and `python` OOM patterns also shows that memory-related events involve different processes and may occur at different times.

However, the available logs do not provide enough information to determine the exact memory usage, workload, or root cause of each termination.

### 7.2 Authentication and System Logging

SSH authentication failure messages are records of unsuccessful authentication attempts handled through the SSH service.

Their frequency and temporal distribution can help administrators identify periods that deserve further inspection.

Nevertheless, repeated authentication failures alone do not prove malicious activity or a successful intrusion.

### 7.3 Log Format and Parsing

The 18 unparsed records demonstrate that Linux system logs can contain special message formats, including repeated-message summaries and process-exit notifications.

A robust log analysis process should preserve these records and classify them separately rather than silently discarding them.

## 8. Limitations

1. **Missing year information:** The timestamps do not include a complete year, so the analysis cannot establish the actual calendar year or reliable cross-year chronology.
2. **Rule-based classification:** Unparsed records are classified using predefined text patterns. Other special message formats may require additional rules.
3. **Template normalization:** Message template grouping depends on the preprocessing and normalization rules used in the project.
4. **Limited system context:** The log records do not provide complete information about memory utilization, process workload, or the original system configuration.
5. **No confirmed incident labels:** High-frequency OOM and authentication messages cannot independently establish the cause or security impact of an event.

## 9. Conclusion

This analysis identifies frequently occurring Linux log message templates, examines unparsed records, and compares the daily frequency patterns of three important templates.

The `httpd` OOM message is the most frequent selected template, appearing 8,903 times. The daily time-series analysis shows that OOM-related messages are concentrated in particular periods, while SSH authentication failures exhibit a more dispersed pattern.

The unparsed-log investigation identifies 13 repeated-message summaries and 5 process-exit records. These results demonstrate the importance of examining non-standard log formats rather than discarding them.

Overall, message template analysis provides a useful way to understand recurring Linux system activities, identify changes in event frequency, and improve the completeness of log preprocessing.

## 10. Reproducibility

The analysis can be reproduced using the following files in the `linux_analysis/` directory:

- `Member2_Template_Analysis.ipynb`
- `parsed_logs.csv`
- `template_frequency.csv`
- `unparsed_logs.csv`
- `anomaly_windows.csv`

The notebook generates the analysis tables, charts, and CSV outputs.

To reproduce the results:

1. Install Python 3, Jupyter Notebook, pandas, and matplotlib.
2. Open the notebook from the `linux_analysis/` directory.
3. Select **Kernel → Restart & Run All**.
4. Verify that the output tables and charts are generated successfully.

---

**Contributor:** Member 2  
**Research Question:** RQ1 — Message Template Frequency and Unparsed Log Analysis  
**Project:** Linux System Log Analysis
