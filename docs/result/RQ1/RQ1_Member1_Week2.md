# RQ1 Analysis Report: Linux Process Distribution and Temporal Activity Patterns (Member 1)

* **Author:** YU-HSIN CHIANG (1140352)
* **Data Source:** [Loghub Linux Dataset](https://github.com/logpai/loghub/tree/master/Linux)
* **Project Repository:** [OS-Final-Project](https://github.com/yiqiaolin/OS-Final-Project)
* **Analysis Notebook:** [RQ1_Member1_Week2.ipynb](./RQ1_Member1_Week2.ipynb)
* **Dataset Overview:** 25,549 successfully parsed log records, covering 72 process and service labels from June 9 to February 28 of the following year, with 1,124 active date-hour intervals.

## 1. Research Objective and Methodology

This study investigates the most frequently recorded Linux processes and services and examines how their logged activities vary over time.

### 1.1 Research Question

Which Linux processes and services generate the most log records, and how does their recorded activity vary across different dates and hours?

### 1.2 Input Data

| Data File | Purpose |
| :--- | :--- |
| [process_frequency.csv](../../../linux_analysis/process_frequency.csv) | Process frequency, ranking, and percentage distribution |
| [daily_frequency.csv](../../../linux_analysis/daily_frequency.csv) | Daily log activity analysis |
| [hourly_frequency.csv](../../../linux_analysis/hourly_frequency.csv) | Hourly activity distribution and peak identification |

### 1.3 Analysis Methods

1. Calculate log frequencies for each process and service label.
2. Calculate the percentage of total parsed records contributed by each process.
3. Arrange daily log counts in chronological order to examine temporal changes.
4. Aggregate log counts across dates by hour of day to examine the 24-hour activity distribution.
5. Identify high-activity dates and hourly intervals for further investigation.

## 2. Process Frequency Ranking and Operating System Behavior

The three most frequently recorded log sources account for approximately 86.58% of all parsed records, while the top five account for approximately 92.16%.

This distribution indicates that recorded Linux system activity is highly concentrated among a small number of kernel and system-service components.

![Figure 1: Linux Process Frequency Ranking](./RQ1_Member1_Week2_Fig1.png)

**Figure 1.** Frequency ranking of the top ten Linux process and service labels, measured in log records.

| Rank | Process | Log Count | Percentage | Operating System Interpretation |
| ---: | :--- | ---: | ---: | :--- |
| 1 | `kernel` | 13,670 | 53.51% | Kernel-level activities involving memory management, process management, hardware, and system status reporting. |
| 2 | `sshd(pam_unix)` | 4,996 | 19.55% | SSH remote access, PAM authentication, and session management. |
| 3 | `ftpd` | 3,453 | 13.52% | File Transfer Protocol service activity. |
| 4 | `su(pam_unix)` | 944 | 3.69% | User identity switching and related authentication activities. |
| 5 | `udev` | 484 | 1.89% | Hardware device detection and device-node management. |
| 6 | `named` | 320 | 1.25% | DNS name resolution services. |
| 7 | `logrotate` | 231 | 0.90% | System log rotation, compression, and management. |
| 8 | `telnetd` | 179 | 0.70% | Telnet remote terminal services. |
| 9 | `unix_chkpwd` | 153 | 0.60% | Password verification support for PAM authentication. |
| 10 | `smartd` | 92 | 0.36% | Storage device health monitoring through S.M.A.R.T. |

The kernel is the dominant log source, accounting for more than half of all parsed records. SSH authentication and FTP services are the second and third most frequently recorded sources.

These findings highlight the importance of kernel management, authentication mechanisms, and network services in the recorded Linux system activity.

However, log frequency should not be interpreted as direct CPU utilization, execution time, or resource consumption.

## 3. Daily Log Activity and High-Activity Periods

The observation period extends from June 9 to February 28 of the following year.

After arranging the records in chronological order, most dates exhibit relatively low log activity. However, a concentrated high-activity period appears between late November and early December, followed by an isolated daily peak in late January.

![Figure 2: Daily Log Activity](./RQ1_Member1_Week2_Fig2.png)

**Figure 2.** Daily variation in Linux log activity, measured in log records per day.

### 3.1 Concentrated High-Activity Period (November 20–December 6)

Nine of the ten highest-activity dates occur within this period.

| Date (MM-DD) | Log Count |
| :--- | ---: |
| 11-21 | 1,791 |
| 12-04 | 1,239 |
| 11-22 | 1,075 |
| 12-03 | 1,006 |
| 11-29 | 879 |
| 12-06 | 866 |
| 11-20 | 856 |
| 12-05 | 841 |
| 11-23 | 819 |

November 21 records the highest daily activity, with 1,791 log records.

This concentration indicates that the system generated substantially more log records during this period than on most other observed dates.

However, further investigation of process composition and message content is necessary to determine whether these increases are associated with memory-related events, authentication failures, or other system activities.

### 3.2 Isolated Daily Peak (January 26)

January 26 records 778 log entries, making it the tenth highest-activity date in the dataset.

Compared with most neighboring dates, this date exhibits a noticeable increase in recorded activity and provides a useful candidate for further short-duration event analysis.

## 4. Hourly Activity Distribution

Log records from different dates are aggregated into 24 hourly categories, from 00:00 to 23:00, to examine the overall activity distribution throughout the day.

![Figure 3: Hourly Log Activity Distribution](./RQ1_Member1_Week2_Fig3.png)

**Figure 3.** Aggregate log activity by hour of day, measured in cumulative log records.

### 4.1 Early-Morning Activity Peak

The highest cumulative hourly activity occurs at 04:00, with 2,401 log records.

This peak may be associated with scheduled tasks, log rotation, or other background maintenance activities.

However, process-level comparisons and event-message analysis are required to determine whether this pattern represents recurring system maintenance.

### 4.2 Daytime Activity Peaks

The cumulative log count reaches 2,059 records at 12:00 and 1,510 records at 14:00.

Several high-activity date-hour intervals are listed below.

| Date and Hour | Log Count |
| :--- | ---: |
| 01-26 12:00 | 713 |
| 12-06 12:00 | 388 |
| 10-25 10:00 | 368 |
| 09-28 09:00 | 367 |
| 06-09 06:00 | 308 |
| 06-10 11:00 | 299 |
| 07-27 14:00 | 299 |
| 09-19 05:00 | 295 |

On January 26, 713 of the 778 daily log records were generated between 12:00 and 12:59, accounting for approximately 91.6% of that day's total activity.

This finding demonstrates that some aggregate hourly peaks may be strongly influenced by a small number of high-density event intervals.

### 4.3 Other Activity Periods

Most hourly intervals between 05:00 and 11:00 contain approximately 1,100–1,400 cumulative log records.

Activity between 18:00 and 22:00 is relatively lower.

Overall, the distribution demonstrates that recorded Linux system activity is not uniformly distributed throughout the day.

## 5. Research Limitations

- Log frequency represents recorded event activity rather than direct CPU utilization, memory consumption, or process execution time.
- Different processes and services may use different logging mechanisms and generate records at different rates.
- Process and service labels do not represent the number of individual running process instances.
- The original timestamps do not contain explicit year information.
- The absence of log records does not necessarily indicate that the system was inactive.
- High log density does not establish the occurrence of a confirmed system failure or security attack.
- This analysis includes only successfully parsed log records.

## 6. Conclusion and Connection to Subsequent Research

The preliminary RQ1 analysis provides the following findings:

1. Linux log activity is highly concentrated among the kernel, SSH authentication services, and FTP services. These components are important sources of recorded operating system activity.

2. Daily and hourly log counts vary considerably. The period from November 20 to December 6 exhibits concentrated high activity, while January 26 contains a distinct daily and hourly peak.

3. Further process-level comparisons are necessary to determine how the composition of recorded activity differs between typical dates and high-activity periods.

4. These findings provide a quantitative foundation for the RQ1 event-template analysis, RQ2 SSH and OOM event investigations, and RQ3 anomaly detection method comparisons.

## 7. Related Resources

- [Preliminary Analysis Notebook](./RQ1_Member1_Week2.ipynb)
- [Week 3 Advanced Analysis Report](./RQ1_Member1_Week3.md)
- [Week 3 Advanced Analysis Notebook](./RQ1_Member1_Week3.ipynb)
- [Loghub Linux Dataset](https://github.com/logpai/loghub/tree/master/Linux)
