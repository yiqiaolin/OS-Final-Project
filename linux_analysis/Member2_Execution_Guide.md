# Member 2 — Execution Guide

## 1. Overview

This document explains how to execute the Linux system log analysis notebook developed by Member 2.

The notebook performs exploratory data analysis, message-template frequency analysis, event and process frequency analysis, time-based analysis, unparsed-log classification, and anomaly investigation.

**Main analysis file:**

`Member2_Template_Analysis.ipynb`

The analysis focuses on identifying frequent Linux log message templates, examining their daily frequency patterns, classifying unparsed records, and investigating potential abnormal event windows.

## 2. Requirements

The following environment is required:

- Python 3
- Jupyter Notebook
- pandas
- matplotlib

The notebook was developed and tested using Jupyter Notebook in an Anaconda environment.

If the required packages are not installed, run the following command in Anaconda Prompt:

```bash
pip install pandas matplotlib jupyter
```

## 3. Project Structure

The project files relevant to Member 2 are organized as follows:

```text
OS-Final-Project/
│
├── dataset/
│
├── src/
│
├── linux_analysis/
│   │
│   ├── Member2_Template_Analysis.ipynb
│   ├── Member2_Execution_Guide.md
│   ├── Member2_Week3_Findings.md
│   │
│   ├── parsed_logs.csv
│   ├── template_frequency.csv
│   ├── unparsed_logs.csv
│   ├── anomaly_windows.csv
│   │
│   ├── top15_templates.csv
│   ├── Member2_event_frequency.csv
│   ├── Member2_process_frequency.csv
│   ├── Member2_daily_frequency.csv
│   ├── Member2_hourly_frequency.csv
│   ├── Member2_unparsed_classification.csv
│   ├── Member2_category_summary.csv
│   ├── Member2_anomaly_message_comparison.csv
│   ├── Member2_anomaly_analysis.csv
│   ├── Member2_anomaly_category_summary.csv
│   └── Member2_template_daily_trend.csv
│
└── docs/
    │
    └── result/
        │
        └── RQ1/
            │
            ├── Member2_RQ1_Analysis.md
            └── Member2_fig2_template_daily_trend.png
```

The `linux_analysis/` directory contains the notebook, required input files, and analysis output CSV files.

The `docs/result/RQ1/` directory contains the formal Member 2 analysis report and the chart used in the report.

## 4. How to Run the Notebook

### Step 1. Download the project

Download or clone the project repository:

https://github.com/yiqiaolin/OS-Final-Project

If using Git, run:

```bash
git clone https://github.com/yiqiaolin/OS-Final-Project.git
```

### Step 2. Open the analysis directory

Navigate to:

`OS-Final-Project/linux_analysis/`

Make sure the required input CSV files are present:

- `parsed_logs.csv`
- `template_frequency.csv`
- `unparsed_logs.csv`
- `anomaly_windows.csv`

### Step 3. Start Jupyter Notebook

Open Anaconda Prompt and navigate to the analysis directory:

```bash
cd path/to/OS-Final-Project/linux_analysis
```

Start Jupyter Notebook:

```bash
jupyter notebook
```

Open:

`Member2_Template_Analysis.ipynb`

### Step 4. Execute the notebook

In Jupyter Notebook:

1. Open `Member2_Template_Analysis.ipynb`.
2. Select the **Kernel** menu.
3. Select **Restart & Run All**.
4. Wait for all cells to finish executing.
5. Check that no error messages appear.

The notebook should be executed from top to bottom so that the required variables and analysis results are generated in the correct order.

## 5. Analysis Workflow

The notebook contains the following analysis sections:

| Analysis | Description |
|---|---|
| Data loading | Load parsed logs, template frequencies, unparsed logs, and anomaly windows |
| Dataset inspection | Examine record counts and data columns |
| Template analysis | Identify the 15 most frequent message templates |
| Event frequency | Count and visualize different event categories |
| Process frequency | Analyze activity by process |
| Daily trend | Examine changes in event counts by date |
| Hourly trend | Examine event distribution by hour |
| Unparsed log classification | Classify records that could not be parsed |
| Anomaly investigation | Examine abnormal time windows and their event patterns |
| Template time-series analysis | Compare daily frequencies of the three selected message templates |
| Summary generation | Display important statistics and analysis results |

## 6. Output Files

After successful execution, the notebook generates or updates the following analysis files in the `linux_analysis/` directory:

| Output file | Description |
|---|---|
| `top15_templates.csv` | Top 15 frequent process-template pairs |
| `Member2_event_frequency.csv` | Event frequency statistics |
| `Member2_process_frequency.csv` | Process frequency statistics |
| `Member2_daily_frequency.csv` | Daily event frequency |
| `Member2_hourly_frequency.csv` | Hourly event frequency |
| `Member2_unparsed_classification.csv` | Classification of unparsed logs |
| `Member2_category_summary.csv` | Summary of event categories |
| `Member2_anomaly_message_comparison.csv` | Message comparison across selected anomaly windows |
| `Member2_anomaly_analysis.csv` | Analysis results for all detected anomaly windows |
| `Member2_anomaly_category_summary.csv` | Summary of anomaly event categories |
| `Member2_template_daily_trend.csv` | Daily frequency of the three selected message templates |

### Report files

The following files are maintained in `docs/result/RQ1/`:

| File | Description |
|---|---|
| `Member2_RQ1_Analysis.md` | Formal report of Member 2's RQ1 analysis |
| `Member2_fig2_template_daily_trend.png` | Line chart showing daily frequencies of the three selected message templates |

The chart is included in the formal report to present the daily temporal patterns of the selected message templates.

If the notebook generates a new version of the chart in `linux_analysis/`, copy the updated PNG into `docs/result/RQ1/` so that the report uses the latest figure.

## 7. Verification

After running the notebook, verify the following:

- All notebook cells have finished executing.
- No Python errors appear.
- The analysis charts and tables are displayed.
- The summary section displays the dataset statistics.
- The expected output CSV files exist in `linux_analysis/`.
- The formal report and report chart exist in `docs/result/RQ1/`.

The current analysis results, based on the project input files used for this analysis, are:

| Metric | Result |
|---|---:|
| Total log lines | 25,567 |
| Successfully parsed records | 25,549 |
| Unparsed records | 18 |
| Unique processes | 72 |
| Unique exact messages | 11,253 |
| Process-template pairs | 1,148 |
| Detected anomaly windows | 14 |

The parsing success rate is approximately 99.93%.

The notebook's verification cell reads the current input CSV files and reports their actual row counts. If the input CSV files are updated, these results may change. Rerun the notebook before reporting new figures.

## 8. Limitations

1. **Missing year information:** The log dataset does not provide a complete year for every timestamp. Therefore, daily and time-based analysis uses the available month, day, and time information.
2. **Rule-based event classification:** Event categories are assigned using predefined text patterns and may not represent every possible system event.
3. **Heuristic anomaly detection:** Anomaly detection uses a predefined threshold and time window. Detected anomaly windows should be treated as potential abnormal activity rather than confirmed security incidents.
4. **No confirmed attack labels:** A high number of authentication failures does not, by itself, prove that an attack occurred.
5. **Limited system context:** The analysis is based on available log records and cannot establish the complete operational state of the original system.
6. **Unparsed records:** The 18 unparsed records are retained and classified separately; they are not included in the 25,549 successfully parsed records.

## 9. Reproducibility

To reproduce the analysis:

1. Obtain the project repository and required input CSV files.
2. Install Python 3, Jupyter Notebook, pandas, and matplotlib.
3. Open the notebook using Jupyter Notebook from the `linux_analysis/` directory.
4. Select **Kernel → Restart & Run All**.
5. Check the generated charts, tables, summary, and output CSV files.
6. Confirm that the dataset statistics match the current input data.
7. Copy the updated report chart into `docs/result/RQ1/` if the chart has been regenerated.
8. Review the formal report to ensure that its figures and statistics match the latest analysis outputs.

The notebook, input files, and generated analysis CSV files are maintained in `linux_analysis/`. The formal report and its report-ready chart are maintained in `docs/result/RQ1/`.

---

**Contributor:** Member 2  
**Project:** Linux System Log Analysis  
**Research Question:** RQ1 — Message Template Frequency and Unparsed Log Analysis  
**Repository:** https://github.com/yiqiaolin/OS-Final-Project
