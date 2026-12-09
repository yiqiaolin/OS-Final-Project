
# Week 3 Advanced Analysis: Process and Temporal Comparisons, OS Interpretation, and Limitations

* **Author:** YU-HSIN CHIANG (1140352)
* **Role:** Member 1
* **Research Question:** RQ1 — Activity Distribution and Temporal Changes
* **Data Source:** [Loghub Linux Dataset](https://github.com/logpai/loghub/tree/master/Linux)
* **Input Data:** [parsed_logs.csv](../../../linux_analysis/parsed_logs.csv)
* **Analysis Notebook:** [RQ1_Member1_Week3.ipynb](./RQ1_Member1_Week3.ipynb)
* **Dataset:** 25,549 successfully parsed log records from a single host, `combo`.

## 1. Research Objective

Building upon the preliminary analysis conducted in Week 2, this study investigates how the composition of Linux log activity changes across different periods and hours.

The objectives are to:

1. Compare process distributions between baseline dates, concentrated high-activity periods, and isolated daily peaks.
2. Identify the major process categories contributing to hourly activity peaks.
3. Interpret the observed patterns using operating system concepts.
4. Distinguish evidence-supported observations from potential explanations and confirmed system failures.

## 2. Methodology

The structured Linux log records are grouped according to their recorded dates, hours, and process labels.

Three date groups are defined based on the preliminary Week 2 results:

| Date Group | Definition |
| :--- | :--- |
| Baseline Period | All remaining 245 dates outside the two selected high-activity groups |
| Concentrated High-Activity Period | November 20 to December 6 |
| Isolated Daily Peak | January 26 |

For each group, the following metrics are calculated:

- Total number of log records
- Number of dates
- Average daily log count
- Percentage distribution of major process categories

The hourly analysis aggregates log records into 24 hourly categories and compares the contribution of major process labels.

These groups are selected retrospectively based on observed log activity and are not ground-truth classifications of normal and abnormal system behavior.

## 3. Comparison of Process Distributions Across Date Groups

![Figure 4: Process Distribution Across Date Groups](./RQ1_Member1_Week3_Fig4.png)

**Figure 4.** Comparison of process composition across the baseline period, concentrated high-activity period, and isolated daily peak.

### 3.1 Quantitative Comparison

| Date Group | Days | Total Logs | Daily Average | kernel | sshd(pam_unix) | ftpd | su(pam_unix) | udev | Others |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline Period | 245 | 12,947 | 52.8 | 15.38% | 36.51% | 25.84% | 6.70% | 2.77% | 12.81% |
| Concentrated High-Activity Period (11-20 to 12-06) | 17 | 11,824 | 695.5 | 94.40% | 2.21% | 0.72% | 0.59% | 0.52% | 1.56% |
| Isolated Daily Peak (01-26) | 1 | 778 | 778.0 | 66.45% | 1.03% | 2.96% | 0.77% | 8.35% | 20.44% |

Percentages are calculated relative to the total log count within each date group. Small differences in percentage totals may result from rounding.

### 3.2 Baseline Period

The baseline period contains 12,947 log records across 245 dates, with an average of approximately 52.8 records per day.

SSH authentication and FTP services are the dominant log sources, accounting for 36.51% and 25.84% of baseline records, respectively.

In comparison, kernel-related records account for only 15.38%.

This distribution indicates that the baseline period is primarily characterized by recorded authentication and network-service activities.

However, the baseline group is a comparison reference and does not establish that every included date represents normal system operation.

### 3.3 Concentrated High-Activity Period

The period from November 20 to December 6 contains 11,824 log records across 17 dates.

The average daily log count reaches approximately 695.5 records, which is about 13.2 times the baseline daily average.

During this period, the kernel contributes 11,162 log records, accounting for approximately 94.40% of the group's total activity.

Among the 11,824 peak-period records, 9,510 contain the phrase "Out of Memory", accounting for approximately 80.43% of all records in this period.

Of these 9,510 records, 8,027 also match the process termination pattern involving `httpd`.

These counts represent matching log records rather than the number of distinct OOM incidents.

This result indicates that repeated memory-related events are a major contributor to the concentrated increase in kernel log activity.

The findings also help explain why the kernel accounts for more than half of all records in the overall dataset, despite having a much smaller proportion during the baseline period.

### 3.4 Isolated Daily Peak

January 26 contains 778 log records, of which 713 occur between 12:00 and 12:59.

Approximately 91.6% of the day's activity is therefore concentrated within a single hour.

Although the kernel remains the largest log source at 66.45%, the proportions of `udev` and other components increase to 8.35% and 20.44%, respectively.

The other components include system services associated with shutdown, initialization, logging, storage monitoring, and time synchronization.

The observed process composition differs substantially from the kernel-dominated high-activity period in November and December.

This comparison demonstrates that high log density can result from different types of operating system activity.

## 4. Comparison of Major Process Distributions Across 24 Hours

![Figure 5: Hourly Process Distribution](./RQ1_Member1_Week3_Fig5.png)

**Figure 5.** Hourly distribution of major Linux process categories, measured in cumulative log records.

### 4.1 Early-Morning Activity Peak

The highest cumulative hourly log count occurs at 04:00, with 2,401 records.

The process-level results show that:

- All 231 `logrotate` records occur at 04:00.
- 880 of the 944 `su(pam_unix)` records occur at 04:00, accounting for approximately 93.22% of all records from this process label.

This concentration is consistent with recurring scheduled maintenance and authentication-related background activities.

The timing and process composition suggest a different activity pattern from the isolated daytime peaks.

However, the specific scheduling configuration cannot be established from hourly counts alone.

### 4.2 Midday Activity Peak

The second-highest cumulative hourly activity occurs at 12:00, with 2,059 log records.

The kernel contributes 1,063 records, accounting for approximately 51.63% of the total activity at this hour.

Two major date-hour intervals contribute substantially to the midday peak:

| Date and Hour | Log Count |
| :--- | ---: |
| January 26, 12:00 | 713 |
| December 6, 12:00 | 388 |

Together, these two intervals account for approximately 53.47% of all records aggregated at 12:00.

Unlike the early-morning concentration of maintenance-related process labels, the midday peak is strongly influenced by individual high-activity intervals.

## 5. Operating System Interpretation

### 5.1 Memory Management and the OOM Killer

Linux manages physical memory and available swap space to support running processes.

When memory allocation cannot be satisfied and memory-reclamation mechanisms are insufficient, the kernel may invoke the Out-of-Memory (OOM) Killer.

The OOM Killer selects a process for termination using memory-related criteria and process-specific adjustments in order to reclaim memory.

During the concentrated high-activity period from November 20 to December 6, repeated OOM-related termination messages involving `httpd` are observed.

These records provide evidence of repeated memory-related process termination and help explain the substantial increase in kernel-generated log activity.

However, the dataset does not provide direct memory utilization measurements, so the exact memory conditions preceding these events cannot be quantified.

### 5.2 System Reboot, Runlevels, and Device Management

The isolated activity peak on January 26 is associated with a different sequence of system events.

The original log sequence between approximately 12:19:56 and 12:22:06 contains messages related to:

1. System shutdown for reboot.
2. A transition to runlevel 6 through `init`.
3. Device management activities involving `udev`.
4. Stopping and restarting system logging services.

In traditional SysV-style Linux systems, runlevel 6 represents a reboot.

System shutdown and initialization can generate numerous records within a short period because multiple services and system components change their operational states.

This sequence provides evidence of a reboot-related activity peak rather than demonstrating that every high-density interval is caused by memory exhaustion or a security attack.

The available records do not establish whether the reboot was planned or triggered by an underlying problem.

### 5.3 Scheduled Maintenance and PAM Authentication

Linux systems can use scheduled tasks, such as cron jobs, to perform recurring maintenance activities.

Examples include:

- System log rotation
- Storage and system maintenance
- Service-related background tasks
- Execution of tasks under different user identities

The concentration of `logrotate` and `su(pam_unix)` records at 04:00 is consistent with scheduled system maintenance.

PAM provides authentication and session-management mechanisms, while `su` allows execution under another user identity.

The observed pattern illustrates how recurring background activities can produce concentrated log activity without necessarily indicating a system failure.

## 6. Research Limitations and Uncertainties

### 6.1 Absence of Ground-Truth Failure Labels

The dataset does not provide official ground-truth failure labels.

High log counts alone cannot establish whether a system failure or security incident occurred.

Process composition and original event messages are therefore required to interpret activity peaks.

### 6.2 Absence of Direct Resource Measurements

The dataset records system events but does not provide continuous measurements of:

- CPU utilization
- Physical memory utilization
- Available swap space
- Network traffic
- Process execution time

Consequently, the analysis cannot quantify the exact resource utilization associated with the observed events.

### 6.3 Timestamp Limitations

The original log timestamps contain month, day, and time information but do not provide explicit years.

The cross-year chronological order is inferred from the sequence of records.

The dataset therefore cannot be reliably associated with specific calendar years or external historical events.

### 6.4 Dataset Scope and Parsing Limitations

The analysis is based on 25,549 successfully parsed records from a single host, `combo`.

Records that could not be parsed or contained encoding problems are excluded from this analysis.

The results describe the observed characteristics of this particular Linux environment and should not be generalized to all Linux systems without additional evidence.

### 6.5 Retrospective Group Selection

The date groups are selected based on activity patterns observed during the preliminary analysis.

They are useful for descriptive comparisons but should not be interpreted as independently validated classifications of normal and abnormal behavior.

## 7. Conclusion

The Week 3 analysis demonstrates that similar increases in log activity can result from different operating system behaviors.

The concentrated high-activity period is dominated by kernel records and repeated OOM-related process termination messages.

In contrast, the isolated January 26 peak is associated with a reboot-related event sequence and increased device-management and system-service activity.

The early-morning activity peak exhibits a concentrated distribution of maintenance-related process labels, consistent with recurring scheduled activities.

These findings demonstrate the importance of combining temporal frequency analysis, process composition, and original event messages when investigating Linux system behavior.

The results provide a foundation for the subsequent RQ2 abnormal-event investigation and RQ3 anomaly detection method comparison.

## 8. Reproducibility

The analysis is implemented using Python, Pandas, and Matplotlib.

The associated notebook retrieves the structured Linux log dataset directly from the project repository, calculates group-level statistics, verifies message-level evidence, and generates Figures 4 and 5.

Required Python packages:

- pandas
- matplotlib

Generated figures:

- RQ1_Member1_Week3_Fig4.png
- RQ1_Member1_Week3_Fig5.png

For the analysis code and execution results, refer to:

- [Week 3 Advanced Analysis Notebook](./RQ1_Member1_Week3.ipynb)
- [Structured Linux Log Dataset](../../../linux_analysis/parsed_logs.csv)
- [Week 2 Preliminary Analysis](./RQ1_Member1_Week2.md)
- [Week 2 Analysis Notebook](./RQ1_Member1_Week2.ipynb)

## 9. References

- [Loghub Linux Dataset](https://github.com/logpai/loghub/tree/master/Linux)
- [Linux Kernel Documentation: Out of Memory Handling](https://docs.kernel.org/mm/oom.html)
- [Linux-PAM Documentation](https://www.linux-pam.org/)
- [Linux logrotate Manual](https://man7.org/linux/man-pages/man8/logrotate.8.html)
