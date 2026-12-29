"""Figures for the experiment results. Every figure is written to docs/figures as a PNG file."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FIGURES = ROOT / "docs" / "figures"

TEXT = "#191919"
MUTED = "#666666"
GRID = "#e4e4e4"
# Categorical colours in a fixed order; the same series keeps its colour in every figure.
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
SEQUENTIAL = LinearSegmentedColormap.from_list("sentinel-blue", ["#f1f6fd", "#8dbbf0", "#257de0", "#143f73"])

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
    "text.color": TEXT,
    "axes.labelcolor": MUTED,
    "axes.edgecolor": "#bdbdbd",
    "axes.titlesize": 10.5,
    "axes.titleweight": "bold",
    "axes.titlelocation": "left",
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "axes.axisbelow": True,
    "grid.color": GRID,
    "grid.linewidth": 0.8,
    "xtick.color": MUTED,
    "ytick.color": MUTED,
    "legend.frameon": False,
    "lines.linewidth": 2.0,
    "lines.markersize": 6.5,
    "figure.dpi": 100,
    "savefig.dpi": 200,
    "savefig.bbox": "tight",
    "savefig.facecolor": "white",
})


def _save(figure, name: str) -> Path:
    FIGURES.mkdir(parents=True, exist_ok=True)
    path = FIGURES / name
    figure.savefig(path)
    plt.close(figure)
    return path


def _heatmap(axis, matrix, rows, columns, title, fmt, maximum) -> None:
    axis.imshow(matrix, cmap=SEQUENTIAL, vmin=0, vmax=maximum, aspect="auto")
    axis.set_xticks(range(len(columns)), labels=columns)
    axis.set_yticks(range(len(rows)), labels=rows)
    axis.set_xlabel("Eşik (başarısız deneme sayısı)")
    axis.set_ylabel("Pencere (dakika)")
    axis.set_title(title)
    axis.grid(False)
    axis.tick_params(length=0)
    for spine in axis.spines.values():
        spine.set_visible(False)
    for row, values in enumerate(matrix):
        for column, value in enumerate(values):
            axis.text(column, row, fmt(value), ha="center", va="center",
                      color="white" if value > 0.55 * maximum else TEXT, fontsize=9.5)


def detection_figures(results: dict) -> list[Path]:
    paths = []
    defaults = results["defaults"]

    # 1. Anomaly detection: threshold sweep for the three method variants.
    sweep = results["anomaly"]["sweep"]
    thresholds = [row["zscore"] for row in sweep]
    series = [
        ("production", "C: taban + ardışık ölçüm (üretim)", BLUE, "o"),
        ("plain", "A: klasik z skoru", ORANGE, "s"),
        ("floors", "B: taban değerleri", AQUA, "^"),
    ]
    figure, (left, right) = plt.subplots(1, 2, figsize=(10.5, 3.9))
    for key, label, colour, marker in series:
        left.plot(thresholds, [row[key]["recall"] * 100 for row in sweep], color=colour, marker=marker, label=label)
        right.plot(thresholds, [max(row[key]["false_alarms_per_host_day"], 0.1) for row in sweep],
                   color=colour, marker=marker, label=label)
        right.annotate(label.split(":")[0], (thresholds[-1], max(sweep[-1][key]["false_alarms_per_host_day"], 0.1)),
                       xytext=(7, 0), textcoords="offset points", va="center", color=TEXT, fontsize=9)
    for axis in (left, right):
        axis.axvline(defaults["zscore"], color=MUTED, linewidth=1, linestyle=(0, (4, 3)))
        axis.set_xlabel("z skoru eşiği")
        axis.set_xticks(thresholds)
    left.set_ylim(60, 102)
    left.set_ylabel("Yakalanan olay oranı (%)")
    left.set_title("Duyarlılık")
    left.annotate("varsayılan eşik", (defaults["zscore"], 61), xytext=(5, 0), textcoords="offset points",
                  color=MUTED, fontsize=8.5)
    left.legend(loc="lower left", bbox_to_anchor=(0.0, 0.08))
    right.set_yscale("log")
    right.set_ylabel("Yanlış alarm (bilgisayar başına günlük)")
    right.set_title("Yanlış alarm (logaritmik ölçek)")
    figure.tight_layout(w_pad=3)
    paths.append(_save(figure, "anomali-esik-taramasi.png"))

    # 2. Sustained threshold rule: false alarms and delay against the number of consecutive samples.
    rows = results["sustained"]["sweep"]
    counts = [row["sustained_samples"] for row in rows]
    figure, (left, right) = plt.subplots(1, 2, figsize=(10.5, 3.6))
    bars = left.bar(counts, [row["false_alarms_per_host_day"] for row in rows], width=0.62, color=BLUE)
    left.bar_label(bars, fmt="%.1f", padding=3, color=TEXT, fontsize=9)
    left.set_xlabel("Ardışık ölçüm sayısı (N)")
    left.set_ylabel("Yanlış alarm (bilgisayar başına günlük)")
    left.set_title("Kısa süreli zirvelerden doğan yanlış alarm")
    left.grid(axis="x", visible=False)
    right.plot(counts, [row["median_delay_seconds"] for row in rows], color=BLUE, marker="o", label="Ortanca")
    right.plot(counts, [row["p95_delay_seconds"] for row in rows], color=ORANGE, marker="s", label="Yüzde 95")
    right.annotate("Ortanca", (counts[-1], rows[-1]["median_delay_seconds"]), xytext=(7, 0),
                   textcoords="offset points", va="center", fontsize=9)
    right.annotate("Yüzde 95", (counts[-1], rows[-1]["p95_delay_seconds"]), xytext=(7, 0),
                   textcoords="offset points", va="center", fontsize=9)
    right.set_xlabel("Ardışık ölçüm sayısı (N)")
    right.set_ylabel("Tespit gecikmesi (saniye)")
    right.set_title("Gerçek aşırı yükün tespit gecikmesi")
    right.set_ylim(bottom=0)
    right.legend(loc="upper left")
    for axis in (left, right):
        axis.set_xticks(counts)
    figure.tight_layout(w_pad=3)
    paths.append(_save(figure, "surekli-esik-kurali.png"))

    # 3. Failed sign-in rule: slow attack recall and benign false alerts over the parameter grid.
    grid = results["login"]["sweep"]
    windows = sorted({row["window_minutes"] for row in grid})
    limits = sorted({row["failed_logins"] for row in grid})
    cell = {(row["window_minutes"], row["failed_logins"]): row for row in grid}
    recall = [[cell[w, k]["attacks"]["slow"]["recall"] * 100 for k in limits] for w in windows]
    false = [[cell[w, k]["false_alerts_per_100_host_days"] for k in limits] for w in windows]
    figure, (left, right) = plt.subplots(1, 2, figsize=(10.5, 3.6))
    _heatmap(left, recall, windows, limits, "Yavaş saldırıda duyarlılık (%)", lambda v: f"{v:.0f}", 100)
    _heatmap(right, false, windows, limits, "Yanlış uyarı (100 bilgisayar-gün başına)", lambda v: f"{v:.1f}",
             max(max(line) for line in false))
    figure.tight_layout(w_pad=3)
    paths.append(_save(figure, "oturum-acma-kurali.png"))
    return paths


def ingest_figures(results: dict) -> list[Path]:
    paths = []

    # 4. Ingestion under concurrent load.
    rows = results["concurrency"]
    levels = [row["concurrency"] for row in rows]
    positions = range(len(levels))
    figure, (left, right) = plt.subplots(1, 2, figsize=(10.5, 3.6))
    for key, label, colour, marker in (
        ("p50_ms", "Ortanca", BLUE, "o"), ("p95_ms", "Yüzde 95", ORANGE, "s"), ("p99_ms", "Yüzde 99", AQUA, "^"),
    ):
        left.plot(positions, [row[key] for row in rows], color=colour, marker=marker, label=label)
        left.annotate(label, (len(levels) - 1, rows[-1][key]), xytext=(7, 0), textcoords="offset points",
                      va="center", fontsize=9)
    left.set_ylabel("Yanıt süresi (ms)")
    left.set_title("Veri kabul isteğinin yanıt süresi")
    left.set_ylim(bottom=0)
    left.legend(loc="upper left")
    bars = right.bar(positions, [row["requests_per_second"] for row in rows], width=0.62, color=BLUE)
    right.bar_label(bars, fmt="%.0f", padding=3, color=TEXT, fontsize=9)
    right.set_ylabel("İstek / saniye")
    right.set_title("İşlenen istek sayısı")
    right.grid(axis="x", visible=False)
    for axis in (left, right):
        axis.set_xticks(list(positions), labels=[str(level) for level in levels])
        axis.set_xlabel("Eş zamanlı ajan bağlantısı")
    figure.tight_layout(w_pad=3)
    paths.append(_save(figure, "veri-kabul-yuk-testi.png"))

    # 5. Effect of the stored history on a single request.
    rows = results["history"]
    sizes = [row["history_samples"] for row in rows]
    figure, axis = plt.subplots(figsize=(5.4, 3.6))
    axis.plot(sizes, [row["p50_ms"] for row in rows], color=BLUE, marker="o", label="Ortanca")
    axis.plot(sizes, [row["p95_ms"] for row in rows], color=ORANGE, marker="s", label="Yüzde 95")
    axis.annotate("Ortanca", (sizes[-1], rows[-1]["p50_ms"]), xytext=(7, 0), textcoords="offset points",
                  va="center", fontsize=9)
    axis.annotate("Yüzde 95", (sizes[-1], rows[-1]["p95_ms"]), xytext=(7, 0), textcoords="offset points",
                  va="center", fontsize=9)
    axis.set_xticks(sizes)
    axis.set_xlabel("Bilgisayarın kayıtlı ölçüm geçmişi (örnek)")
    axis.set_ylabel("Yanıt süresi (ms)")
    axis.set_title("Geçmiş uzunluğunun yanıt süresine etkisi")
    axis.set_ylim(bottom=0)
    axis.legend(loc="upper left")
    figure.tight_layout()
    paths.append(_save(figure, "gecmis-uzunlugu-etkisi.png"))
    return paths


def real_figure(results: dict) -> Path:
    """Recorded telemetry of this computer with the real loads shaded and the alarms marked."""
    samples = results["samples"]
    minutes = [sample["t"] / 60 for sample in samples]
    panels = [
        ("cpu", "İşlemci kullanımı (%)", lambda s: s["cpu"], ("anomaly.cpu", "perf.cpu")),
        ("processes", "Süreç sayısı", lambda s: s["process_count"], ("anomaly.processes",)),
        ("upload", "Giden trafik (MB/sn)", lambda s: s["net_sent_rate"] / 1e6, ("anomaly.upload",)),
    ]
    figure, axes = plt.subplots(len(panels), 1, figsize=(9.2, 7.2), sharex=True)
    for axis, (kind, title, value, rules) in zip(axes, panels, strict=True):
        values = [value(sample) for sample in samples]
        for interval in results["intervals"]:
            if interval["kind"] == kind:
                axis.axvspan(minutes[interval["start"]], minutes[min(interval["end"], len(minutes) - 1)],
                             color="#e9e9e9", linewidth=0, label="Gerçek yük")
        axis.plot(minutes, values, color=BLUE, linewidth=1.4, label="Ölçüm")
        alarms = [index for index, sample in enumerate(samples) if any(rule in sample["alarms"] for rule in rules)]
        axis.scatter([minutes[i] for i in alarms], [values[i] for i in alarms], color=ORANGE, s=22, zorder=3,
                     edgecolor="white", linewidth=0.8, label="Alarm üreten ölçüm")
        axis.set_title(title)
        axis.set_ylim(bottom=0)
    axes[-1].set_xlabel("Kayıt başlangıcından itibaren süre (dakika)")
    # One legend for the three panels, outside the plots so that it never covers a measurement.
    handles, labels = axes[0].get_legend_handles_labels()
    unique = dict(zip(labels, handles, strict=False))
    figure.legend(unique.values(), unique.keys(), loc="upper right", ncol=3, fontsize=9, bbox_to_anchor=(0.99, 1.0))
    figure.tight_layout(rect=(0, 0, 1, 0.97))
    return _save(figure, "gercek-veri-dogrulama.png")


def retrieval_figures(results: dict, names: dict[str, str], similarity: float) -> list[Path]:
    """Search methods by query language, and the accuracy of the message patterns by threshold."""
    methods = results["search"]["methods"]
    figure, axis = plt.subplots(figsize=(8, 4.2))
    height = 0.38
    for side, (scope, label, colour) in enumerate((("en", "İngilizce sorgu", BLUE), ("tr", "Türkçe sorgu", ORANGE))):
        values = [methods[name][scope]["map"] for name in names]
        bars = axis.barh([i + (side - 0.5) * height for i in range(len(values))], values, height * 0.92, label=label, color=colour)
        axis.bar_label(bars, [f"{value:.2f}".replace(".", ",") for value in values], padding=3, color=TEXT, fontsize=9)
    axis.set_yticks(range(len(names)), list(names.values()))
    axis.invert_yaxis()
    axis.set_xlim(0, 1)
    axis.set_xlabel("Ortalama kesinlik (MAP)")
    axis.legend(loc="upper right")
    paths = [_save(figure, "arama-yontemleri.png")]

    figure, axis = plt.subplots(figsize=(8, 3.8))
    for source, label, colour, marker in (("openssh", "OpenSSH", BLUE, "o"), ("linux", "Linux", ORANGE, "s"),
                                          ("windows", "Windows", "#2f855a", "^")):
        scores = results["patterns"][source]["by_threshold"]
        axis.plot([float(value) for value in scores], [row["grouping_accuracy"] for row in scores.values()],
                  color=colour, marker=marker, label=label)
    axis.axvline(similarity, color=MUTED, linewidth=1, linestyle=(0, (4, 3)))
    axis.annotate("kullanılan", (similarity, 0.03), xytext=(5, 0), textcoords="offset points", color=MUTED, fontsize=8.5)
    axis.set_xlabel("Benzerlik eşiği")
    axis.set_ylabel("Gruplama doğruluğu")
    axis.set_ylim(0, 1.05)
    axis.legend(loc="lower left")
    return [*paths, _save(figure, "gunluk-kaliplari.png")]
