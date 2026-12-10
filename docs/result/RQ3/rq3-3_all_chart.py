from pathlib import Path
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import numpy as np
import pandas as pd

plt.rcParams['font.sans-serif'] = ['DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

# 確保存到與此腳本相同的 RQ3 資料夾內，避免工作目錄不同而存錯地方
SCRIPT_DIR = Path(__file__).resolve().parent
DATA_DIR = SCRIPT_DIR / 'output' 
OUT_DIR = SCRIPT_DIR

# 讀取四個 CSV 檔案
df_burst = pd.read_csv(DATA_DIR / 'rq3_3_temporal_burst_results.csv')
df_sens = pd.read_csv(DATA_DIR / 'rq3_3_sensitivity_analysis.csv')
df_top3_win = pd.read_csv(DATA_DIR / 'top3_windows.csv')
df_top3_ev = pd.read_csv(DATA_DIR / 'top3_overall_events.csv')

# Unified visual style
BG_COLOR = '#FFFFFF'
PRIMARY = '#2B5B84'
SECONDARY = '#4A7C59'
ACCENT = '#D97724'
GRID_COLOR = '#E2E8F0'
TEXT_COLOR = '#1E293B'


def style_ax(ax):
    ax.set_facecolor(BG_COLOR)
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    ax.spines['left'].set_color('#94A3B8')
    ax.spines['bottom'].set_color('#94A3B8')
    ax.tick_params(colors=TEXT_COLOR, labelsize=10)
    ax.yaxis.grid(True, linestyle='--', alpha=0.7, color=GRID_COLOR)
    ax.set_axisbelow(True)


# ==========================================
# Chart 1: Top 3 High-Density Burst Windows (Total Logs vs. Peak per Minute)
# ==========================================
df_top3_sorted = df_top3_win.sort_values('top_rank').reset_index(drop=True)
labels_1 = [
    f"Top {int(r['top_rank'])}\n{str(r['start'])[:10]}\n{str(r['start'])[11:16]}~{str(r['end'])[11:16]}"
    for _, r in df_top3_sorted.iterrows()
]
total_logs = df_top3_sorted['total_logs'].astype(int).tolist()
peak_logs = df_top3_sorted['peak_per_bucket'].astype(int).tolist()

fig, ax = plt.subplots(figsize=(8.5, 5.2), dpi=200)
fig.patch.set_facecolor(BG_COLOR)
style_ax(ax)

x = np.arange(len(labels_1))
width = 0.34

rects1 = ax.bar(
    x - width / 2, total_logs, width,
    label='Total Logs (total_logs)',
    color=PRIMARY, edgecolor='none', zorder=3
)
rects2 = ax.bar(
    x + width / 2, peak_logs, width,
    label='Peak per Minute (peak/min)',
    color=ACCENT, edgecolor='none', zorder=3
)

ax.set_xticks(x)
ax.set_xticklabels(labels_1, fontsize=10, color=TEXT_COLOR)
ax.set_ylabel('Number of Logs', fontsize=11, fontweight='bold', color=TEXT_COLOR)
ax.set_title(
    'Top 3 High-Density Burst Windows (1min Window, Threshold >= 20)',
    loc='left', fontsize=12, fontweight='bold', color=TEXT_COLOR, pad=14
)
ax.set_ylim(0, max(total_logs + peak_logs) * 1.15)
ax.legend(frameon=True, facecolor='#F8FAFC', edgecolor='#CBD5E1', fontsize=10, loc='upper right')

for rect in rects1:
    h = rect.get_height()
    ax.annotate(
        f'{h:,}', xy=(rect.get_x() + rect.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=10, fontweight='bold', color=PRIMARY
    )
for rect in rects2:
    h = rect.get_height()
    ax.annotate(
        f'{h:,}', xy=(rect.get_x() + rect.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=10, fontweight='bold', color=ACCENT
    )

plt.tight_layout()
plt.savefig(OUT_DIR / 'rq3-3_chart1_top3_burst_windows.png', dpi=200, bbox_inches='tight')
plt.close()


# ==========================================
# Chart 2: Top Event Templates Combined Across Top 3 Burst Windows
# ==========================================
def clean_event_label(ev: str) -> str:
    ev_str = str(ev).strip()
    if ev_str.startswith('kernel: NET: Registered protocol family'):
        return 'kernel: NET: Registered protocol family'
    if ev_str.startswith('kernel: audit('):
        return 'kernel: audit (syscall/exit)'
    if ev_str.startswith('kernel: kjournald starting.'):
        return 'kernel: kjournald starting'
    if ev_str.startswith('kernel: PCI: Found IRQ'):
        return 'kernel: PCI: Found IRQ'
    if ev_str.startswith('kernel: 3c59x:'):
        return 'kernel: 3c59x driver info'
    if '3Com PCI 3c905C Tornado' in ev_str:
        return 'kernel: 3Com PCI 3c905C Tornado'
    ev_clean = ev_str.replace(' <NUM>', '')
    return ev_clean[:46] + '...' if len(ev_clean) > 46 else ev_clean


df_ev_top10 = df_top3_ev.sort_values('count', ascending=False).head(10).iloc[::-1]
events = [clean_event_label(x) for x in df_ev_top10['event_type'].tolist()]
counts = df_ev_top10['count'].astype(int).tolist()
colors_2 = [SECONDARY if e.startswith('udev:') else PRIMARY for e in events]

fig, ax = plt.subplots(figsize=(9.6, 5.6), dpi=200)
fig.patch.set_facecolor(BG_COLOR)
ax.set_facecolor(BG_COLOR)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
ax.spines['left'].set_color('#94A3B8')
ax.spines['bottom'].set_color('#94A3B8')
ax.xaxis.grid(True, linestyle='--', alpha=0.7, color=GRID_COLOR)
ax.set_axisbelow(True)

y_pos = np.arange(len(events))
bars = ax.barh(y_pos, counts, height=0.62, color=colors_2, zorder=3)

ax.set_yticks(y_pos)
ax.set_yticklabels(events, fontsize=9.5, color=TEXT_COLOR)
ax.set_xlabel('Occurrence Count', fontsize=11, fontweight='bold', color=TEXT_COLOR)
ax.set_title(
    'Top 10 Event Templates Combined Across Top 3 Burst Windows',
    loc='left', fontsize=12, fontweight='bold', color=TEXT_COLOR, pad=14
)
ax.set_xlim(0, max(counts) * 1.18)

for bar in bars:
    w = bar.get_width()
    ax.annotate(
        f'{w}',
        xy=(w, bar.get_y() + bar.get_height() / 2),
        xytext=(5, 0), textcoords="offset points",
        ha='left', va='center', fontsize=9.5, fontweight='bold', color=TEXT_COLOR
    )

legend_handles = [
    Patch(facecolor=PRIMARY, label='kernel events'),
    Patch(facecolor=SECONDARY, label='udev events')
]
ax.legend(handles=legend_handles, frameon=True, facecolor='#F8FAFC', edgecolor='#CBD5E1', fontsize=9.5, loc='lower right')

plt.tight_layout()
plt.savefig(OUT_DIR / 'rq3-3_chart2_top3_event_types.png', dpi=200, bbox_inches='tight')
plt.close()


# ==========================================
# Chart 3: Sensitivity Analysis Across Time Windows and Density Thresholds
# ==========================================
configs = [
    f"{r['time_window']}\nth={int(r['threshold'])}"
    for _, r in df_sens.iterrows()
]
cand_windows = df_sens['candidate_windows'].astype(int).tolist()
det_logs = df_sens['total_detected_logs'].astype(int).tolist()
bar_colors = [PRIMARY if str(r['time_window']) == '1min' else SECONDARY for _, r in df_sens.iterrows()]

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 5.0), dpi=200)
fig.patch.set_facecolor(BG_COLOR)

x3 = np.arange(len(configs))

style_ax(ax1)
b1 = ax1.bar(x3, cand_windows, width=0.55, color=bar_colors, zorder=3)
ax1.set_xticks(x3)
ax1.set_xticklabels(configs, fontsize=9.5, color=TEXT_COLOR)
ax1.set_ylabel('Candidate Windows', fontsize=10.5, fontweight='bold', color=TEXT_COLOR)
ax1.set_title('(a) Candidate Windows Count', fontsize=11.5, fontweight='bold', color=TEXT_COLOR, pad=10)
ax1.set_ylim(0, max(cand_windows) * 1.15)
for bar in b1:
    h = bar.get_height()
    ax1.annotate(
        f'{h:,}', xy=(bar.get_x() + bar.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=9.5, fontweight='bold', color=TEXT_COLOR
    )

style_ax(ax2)
b2 = ax2.bar(x3, det_logs, width=0.55, color=bar_colors, zorder=3)
ax2.set_xticks(x3)
ax2.set_xticklabels(configs, fontsize=9.5, color=TEXT_COLOR)
ax2.set_ylabel('Total Detected Logs', fontsize=10.5, fontweight='bold', color=TEXT_COLOR)
ax2.set_title('(b) Total Detected Logs', fontsize=11.5, fontweight='bold', color=TEXT_COLOR, pad=10)
ax2.set_ylim(0, max(det_logs) * 1.15)
for bar in b2:
    h = bar.get_height()
    ax2.annotate(
        f'{h:,}', xy=(bar.get_x() + bar.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=9.5, fontweight='bold', color=TEXT_COLOR
    )

legend_handles_3 = [
    Patch(facecolor=PRIMARY, label='1min window'),
    Patch(facecolor=SECONDARY, label='5min window')
]
ax2.legend(handles=legend_handles_3, frameon=True, facecolor='#F8FAFC', edgecolor='#CBD5E1', fontsize=9.5, loc='upper right')

fig.suptitle(
    'Sensitivity Analysis Across Time Windows and Density Thresholds',
    fontsize=13, fontweight='bold', color=TEXT_COLOR, y=0.99
)

plt.tight_layout(rect=[0, 0, 1, 0.94])
plt.savefig(OUT_DIR / 'rq3-3_chart3_sensitivity_analysis.png', dpi=200, bbox_inches='tight')
plt.close()

print("Updated charts successfully in:", OUT_DIR)