# Member 2 — Week 3 Findings

## 1. Purpose

This document summarizes Member 2's Week 3 analysis of Linux system
logs. It extends the earlier frequency and time-trend exploration by
examining detected anomaly windows, inspecting representative raw log
records, and interpreting the findings using operating-system concepts.

## 2. Dataset and analysis scope

The latest project input files used for this analysis contain the
following dataset statistics:

| Item | Result |
|---|---:|
| Total log lines | 25,567 |
| Parsed log lines | 25,549 |
| Unparsed log lines | 18 |
| Unique processes | 72 |
| Unique exact messages | 11,253 |
| Unique process-template pairs | 1,148 |
| Detected anomaly windows | 14 |

The parsing success rate is approximately 99.93%.

The source timestamps do not contain a year. The analysis therefore uses
month-day and time values and cannot establish the actual calendar year
or cross-year chronology.

The 18 unparsed records are retained separately. They consist of 13
repeated-message summaries and 5 process-exit records, based on the
rule-based classification in the Member 2 notebook.

## 3. Anomaly detection method

An anomaly window is identified when the number of selected
failure-event records reaches at least 20 within a one-minute interval.
These are heuristic results, not ground-truth security incident labels.
The method locates unusually concentrated failure activity for further
inspection; it does not determine the cause, intent, or security impact.

## 4. Analysis of all 14 anomaly windows

The analysis identified 14 anomaly windows containing 419 selected
failure events in total.

| Metric | Result |
|---|---:|
| Number of anomaly windows | 14 |
| Total selected failure events | 419 |
| Windows whose main event was SSH Authentication Failure | 13 |
| Events in those SSH-main windows | 373 |
| Windows whose main event was Other Error/Failure | 1 |
| Events in that Other Error/Failure window | 46 |
| Mean events per window | 29.93 |
| Minimum events in a window | 20 |
| Maximum events in a window | 50 |

SSH Authentication Failure was the main event type in 13 of 14 windows
(92.86% of windows). The 373 events in the SSH-main windows account for
89.02% of the 419 selected events. These percentages use different
denominators: number of windows versus number of events.

The largest window occurred at 08-29 07:23, with 50 events. The
preceding window at 08-29 07:22 contained 30 events. Together, these
consecutive minute-level windows contained 80 selected failure events.
Other high-count windows included 46 events at 06-30 20:53 and 46 events
at 07-10 16:02. The smallest windows contained 20 events.

## 5. Representative raw-log investigations

### 5.1 08-29 07:23 --- SSH authentication failures

- Events: 50
- Process: `sshd(pam_unix)`
- Event classification: `SSH Authentication Failure`
- Raw log line range: 4339--4388
- Distinct full message strings in the inspected result: 1

The records show repeated SSH authentication failure messages associated
with the `root` account, concentrated within one minute. This is
evidence of concentrated authentication failures, but the excerpt alone
does not establish whether the activity was malicious or whether an
intrusion succeeded.

### 5.2 06-30 20:53 --- Other Error/Failure

- Events: 46
- Process: `klogind`
- Event classification: `Other Error/Failure`
- Raw log line range: 1540--1585

Message-level inspection separated the 46 records into:

| Message type | Count |
|---|---:|
| Kerberos authentication failed | 23 |
| Software caused connection abort | 15 |
| Permission denied in replay cache code | 8 |
| **Total** | **46** |

This example shows that one broad event label can contain several
underlying message types. The replay-cache permission message indicates
a permission-related error in that operation; it does not prove that a
replay attack occurred.

### 5.3 07-10 16:02 --- SSH authentication failures

- Events: 46
- Process: `sshd(pam_unix)`
- Event classification: `SSH Authentication Failure`
- Raw log line range: 2153--2198
- Distinct full message strings in the inspected result: 1

As in the 08-29 example, the records show repeated SSH authentication
failure messages associated with the `root` account within one minute.
Their similarity is a useful observation, but does not prove that they
share the same source or cause.

## 6. Operating-system interpretation

### 6.1 SSH and Linux authentication

The `sshd` process handles incoming SSH connections. The `pam_unix`
label indicates use of the Unix PAM authentication module in the logged
authentication path. PAM (Pluggable Authentication Modules) provides a
modular authentication framework used by Linux services.

The large number of SSH authentication failures shows how system logs
can help administrators identify periods of concentrated
remote-authentication failures and decide which periods require further
investigation. Repeated failures alone do not demonstrate a successful
intrusion.

### 6.2 Kerberos and replay cache

Kerberos is a network authentication protocol that uses tickets to
support identity verification between clients and services. In relevant
Kerberos mechanisms, a replay cache helps detect repeated authentication
data and reduce replay-related risks.

The 06-30 20:53 window contains Kerberos authentication failures,
connection-abort messages, and a replay-cache permission-denied message.
This demonstrates why inspecting original messages can provide more
detail than relying only on a broad event category. The available log
evidence does not establish the underlying configuration cause or prove
that a replay attack occurred.

### 6.3 System logging and reliability

System logs record information about processes, services, authentication
activity, and errors. They support monitoring, troubleshooting, and
investigation of unusual system behavior.

For example, the consecutive windows at 08-29 07:22 and 07:23 contain 30
and 50 selected failure events. This concentration helps identify a
period for closer review. Logging therefore provides operational
evidence that can assist administrators in maintaining and
troubleshooting system services.

## 7. Limitations

1. **Missing year:** Source timestamps do not contain a year, so the
   analysis cannot establish the calendar year or cross-year ordering.
2. **Heuristic threshold:** Anomaly windows use a rule-based threshold
   of at least 20 selected failure events in one minute. This is an
   analysis choice, not proof of malicious activity.
3. **No ground-truth labels:** The dataset does not provide verified
   labels for attacks or confirmed incidents. Precision, recall, and
   detection accuracy cannot be reliably calculated from the current
   data.
4. **Rule-based event classification:** Different raw messages can be
   grouped into one broad event category, as shown by the 46
   `Other Error/Failure` records in the Kerberos-related example.
5. **Limited representative inspection:** Three windows were inspected
   in detail. Their characteristics should not be assumed to describe
   every one of the 14 windows.
6. **No confirmed cause:** The log records show observed messages and
   timestamps, but do not establish user intent, successful compromise,
   or the exact root cause of the errors.

## 8. Generated analysis outputs

The Member 2 notebook generates or updates the following analysis outputs:

### 8.1 Anomaly Analysis

- `Member2_anomaly_message_comparison.csv` — message-level comparison for three representative anomaly windows.
- `Member2_anomaly_analysis.csv` — summary of all 14 detected anomaly windows, including event counts, main event labels, message breakdowns, and raw line ranges.
- `Member2_anomaly_category_summary.csv` — grouped summary by main event label.

### 8.2 Message Template and Frequency Analysis

- `top15_templates.csv` — the 15 most frequent process-template pairs.
- `Member2_template_daily_trend.csv` — daily frequency data for the three selected message templates.
- `Member2_fig2_template_daily_trend.png` — line chart showing the daily frequency trends of the three selected templates.

### 8.3 Other Frequency Analysis

- `Member2_category_summary.csv` — summary of classified event categories.
- `Member2_daily_frequency.csv` — daily event frequency.
- `Member2_hourly_frequency.csv` — hourly event frequency.
- `Member2_event_frequency.csv` — event frequency summary.
- `Member2_process_frequency.csv` — process frequency summary.
- `Member2_unparsed_classification.csv` — classification results for the 18 unparsed records.

The notebook also displays a message-composition comparison for three representative anomaly windows, an event-count chart for all 14 anomaly windows, and a chart showing the distribution of main event types.

## 9. Conclusion

The 14 detected anomaly windows contain 419 selected failure events. SSH
Authentication Failure is the main event type in 13 windows, while one
window is classified as Other Error/Failure. Detailed inspection of the
latter reveals multiple Kerberos-related and connection-related messages
hidden by the broad event label.

These findings demonstrate the value of combining frequency analysis,
anomaly-window inspection, and raw-message review. The results identify
periods and message patterns that merit investigation. Given the
limitations, they should not be treated as confirmed attacks or proof of
system compromise.
