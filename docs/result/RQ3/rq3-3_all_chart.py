from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

plt.rcParams['font.sans-serif'] = ['DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

# 確保存到與此腳本相同的 RQ3 資料夾內，避免工作目錄不同而存錯地方
OUT_DIR = Path(__file__).resolve().parent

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
fig, ax = plt.subplots(figsize=(8.5, 5.2), dpi=200)
fig.patch.set_facecolor(BG_COLOR)
style_ax(ax)

labels_1 = [
    'Top 1\n2006-01-26\n12:22~12:24',
    'Top 2\n2005-12-06\n12:20~12:25',
    'Top 3\n2005-10-25\n10:06~10:11'
]
total_logs = [612, 369, 365]
peak_logs = [513, 150, 184]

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
    'Figure 1: Top 3 High-Density Burst Windows (1min Window, Threshold >= 20)',
    loc='left', fontsize=12, fontweight='bold', color=TEXT_COLOR, pad=14
)
ax.set_ylim(0, 700)
ax.legend(frameon=True, facecolor='#F8FAFC', edgecolor='#CBD5E1', fontsize=10, loc='upper right')

for rect in rects1:
    h = rect.get_height()
    ax.annotate(
        f'{h}', xy=(rect.get_x() + rect.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=10, fontweight='bold', color=PRIMARY
    )
for rect in rects2:
    h = rect.get_height()
    ax.annotate(
        f'{h}', xy=(rect.get_x() + rect.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=10, fontweight='bold', color=ACCENT
    )

plt.tight_layout()
plt.savefig(OUT_DIR / 'rq3-3_chart1_top3_burst_windows.png', dpi=200, bbox_inches='tight')
plt.close()

# ==========================================
# Chart 2: Top Event Templates Combined Across Top 3 Burst Windows
# ==========================================
fig, ax = plt.subplots(figsize=(9.2, 5.6), dpi=200)
fig.patch.set_facecolor(BG_COLOR)
ax.set_facecolor(BG_COLOR)
ax.spines['top'].set_visible(False)
ax.spines['right'].set_visible(False)
ax.spines['left'].set_color('#94A3B8')
ax.spines['bottom'].set_color('#94A3B8')
ax.xaxis.grid(True, linestyle='--', alpha=0.7, color=GRID_COLOR)
ax.set_axisbelow(True)

events = [
    'kernel: NET protocol family',
    'kernel: audit (syscall/exit)',
    "udev: create node '/udev/vcs1'",
    "udev: create node '/udev/vcsa1'",
    "udev: create node '/udev/vcs6'",
    "udev: create node '/udev/vcsa2'",
    'kernel: parport0 (0x378)',
    'kernel: PCI Found IRQ',
    'kernel: 3c59x driver info',
    'kernel: 3Com 3c905C Tornado'
][::-1]
counts = [18, 14, 7, 7, 6, 6, 6, 6, 6, 6][::-1]
colors_2 = [SECONDARY if e.startswith('udev:') else PRIMARY for e in events]

y_pos = np.arange(len(events))
bars = ax.barh(y_pos, counts, height=0.62, color=colors_2, zorder=3)

ax.set_yticks(y_pos)
ax.set_yticklabels(events, fontsize=10, color=TEXT_COLOR)
ax.set_xlabel('Occurrence Count', fontsize=11, fontweight='bold', color=TEXT_COLOR)
ax.set_title(
    'Figure 2: Top 10 Event Templates Combined Across Top 3 Burst Windows',
    loc='left', fontsize=12, fontweight='bold', color=TEXT_COLOR, pad=14
)
ax.set_xlim(0, 21)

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
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 5.0), dpi=200)
fig.patch.set_facecolor(BG_COLOR)

configs = ['1min\nth=10', '1min\nth=20', '1min\nth=30', '1min\nth=50', '5min\nth=50', '5min\nth=100']
cand_windows = [472, 224, 49, 23, 27, 13]
det_logs = [12486, 9117, 4996, 3695, 4872, 3644]
bar_colors = [PRIMARY, PRIMARY, PRIMARY, PRIMARY, SECONDARY, SECONDARY]

x3 = np.arange(len(configs))

# Left subplot: Candidate Windows Count
style_ax(ax1)
b1 = ax1.bar(x3, cand_windows, width=0.55, color=bar_colors, zorder=3)
ax1.set_xticks(x3)
ax1.set_xticklabels(configs, fontsize=9.5, color=TEXT_COLOR)
ax1.set_ylabel('Candidate Windows', fontsize=10.5, fontweight='bold', color=TEXT_COLOR)
ax1.set_title('(a) Candidate Windows Count', fontsize=11.5, fontweight='bold', color=TEXT_COLOR, pad=10)
ax1.set_ylim(0, 540)
for bar in b1:
    h = bar.get_height()
    ax1.annotate(
        f'{h}', xy=(bar.get_x() + bar.get_width() / 2, h),
        xytext=(0, 4), textcoords="offset points",
        ha='center', va='bottom', fontsize=9.5, fontweight='bold', color=TEXT_COLOR
    )

# Right subplot: Total Detected Logs
style_ax(ax2)
b2 = ax2.bar(x3, det_logs, width=0.55, color=bar_colors, zorder=3)
ax2.set_xticks(x3)
ax2.set_xticklabels(configs, fontsize=9.5, color=TEXT_COLOR)
ax2.set_ylabel('Total Detected Logs', fontsize=10.5, fontweight='bold', color=TEXT_COLOR)
ax2.set_title('(b) Total Detected Logs', fontsize=11.5, fontweight='bold', color=TEXT_COLOR, pad=10)
ax2.set_ylim(0, 14200)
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
    'Figure 3: Sensitivity Analysis Across Time Windows and Density Thresholds',
    fontsize=13, fontweight='bold', color=TEXT_COLOR, y=0.99
)

plt.tight_layout(rect=[0, 0, 1, 0.94])
plt.savefig(OUT_DIR / 'rq3-3_chart3_sensitivity_analysis.png', dpi=200, bbox_inches='tight')
plt.close()

print("Replaced original charts in:", OUT_DIR)