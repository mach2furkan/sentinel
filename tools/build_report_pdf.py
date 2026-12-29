"""Builds docs/RAPOR.pdf from docs/RAPOR.md.

The Markdown source is converted to HTML, formulas and diagrams are rendered in a headless
Chrome (MathJax and Mermaid, loaded from a CDN) and the page is printed to PDF. Requires the
"markdown" package (pip install markdown), Chrome or Chromium and an internet connection.

    python tools/build_report_pdf.py

A cover page for handing the report in is added when the author is given; the details are used only in
that file and are not stored in the repository:

    python tools/build_report_pdf.py --author "Ad Soyad" --number 12345 --school "Üniversite" \\
        --department "Bölüm" --course "Ders" --advisor "Danışman" --output Teslim-Raporu.pdf
"""

import argparse
import html
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "RAPOR.md"
TARGET = ROOT / "docs" / "RAPOR.pdf"
CHROME_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome", "chromium", "chromium-browser", "chrome",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
)

PAGE = """<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>Sentinel Teknik Proje Raporu</title>
<style>
  @page {{ size: A4; margin: 22mm 18mm 20mm 18mm; }}
  body {{ font-family: "Helvetica Neue", Helvetica, Arial, sans-serif; font-size: 10.5pt; line-height: 1.5; color: #1a1a1a; }}
  h1 {{ font-size: 22pt; margin: 0 0 4pt; color: #0f2747; }}
  h2 {{ font-size: 15pt; margin: 22pt 0 8pt; padding-bottom: 4pt; border-bottom: 1.2pt solid #0f2747; color: #0f2747;
        break-after: avoid; }}
  h3 {{ font-size: 12pt; margin: 16pt 0 6pt; color: #16365f; break-after: avoid; }}
  p, li {{ orphans: 3; widows: 3; }}
  a {{ color: #1b5cab; text-decoration: none; }}
  table {{ border-collapse: collapse; width: 100%; margin: 8pt 0 12pt; font-size: 9pt; break-inside: avoid; }}
  th, td {{ border: 0.6pt solid #c9d1dc; padding: 4pt 6pt; text-align: left; vertical-align: top; }}
  th {{ background: #eef2f7; font-weight: 600; }}
  code {{ font-family: Menlo, Consolas, monospace; font-size: 8.8pt; background: #f2f4f7; padding: 0 2pt; }}
  pre {{ background: #f2f4f7; padding: 8pt 10pt; font-size: 8.5pt; line-height: 1.35; break-inside: avoid; white-space: pre-wrap; }}
  pre code {{ background: none; padding: 0; }}
  img {{ max-width: 100%; display: block; margin: 8pt auto; break-inside: avoid; }}
  .mermaid {{ text-align: center; margin: 10pt 0; break-inside: avoid; }}
  .cover {{ height: 245mm; display: flex; flex-direction: column; text-align: center; break-after: page; }}
  .cover .school {{ font-size: 14pt; line-height: 1.6; padding-top: 12mm; }}
  .cover .title {{ margin: auto 0; }}
  .cover .title strong {{ display: block; font-size: 32pt; color: #0f2747; }}
  .cover .title span {{ font-size: 14pt; }}
  .cover table {{ width: 130mm; margin: 0 auto 14mm; font-size: 11pt; }}
  .cover th {{ white-space: nowrap; }}
  .math-block {{ margin: 8pt 0; break-inside: avoid; }}
</style>
<script>
  window.MathJax = {{ tex: {{ inlineMath: [["\\\\(", "\\\\)"]], displayMath: [["\\\\[", "\\\\]"]] }}, svg: {{ fontCache: "global" }} }};
</script>
<script src="https://cdn.jsdelivr.net/npm/mathjax@3/es5/tex-svg.js"></script>
<script type="module">
  import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";
  mermaid.initialize({{ startOnLoad: true, theme: "neutral" }});
</script>
</head>
<body>
{body}
</body>
</html>
"""


def find_chrome() -> str:
    for candidate in CHROME_CANDIDATES:
        path = candidate if Path(candidate).is_file() else shutil.which(candidate)
        if path:
            return path
    raise SystemExit("Chrome veya Chromium bulunamadı.")


def convert(text: str) -> str:
    """Markdown to HTML. Formulas and diagrams are set aside first so the converter cannot alter them."""
    try:
        import markdown
    except ImportError as exc:
        raise SystemExit("Gerekli paket kurulu değil: pip install markdown") from exc

    kept: list[str] = []

    def keep(fragment: str) -> str:
        kept.append(fragment)
        return f"KORUNAN{len(kept) - 1}PARCA"

    text = re.sub(r"```mermaid\n(.*?)```", lambda m: keep(f'<pre class="mermaid">{html.escape(m.group(1))}</pre>'),
                  text, flags=re.S)
    text = re.sub(r"```math\n(.*?)\n```", lambda m: keep(f'<div class="math-block">\\[{html.escape(m.group(1))}\\]</div>'),
                  text, flags=re.S)
    text = re.sub(r"\$(?!\s)([^$\n]+?)(?<!\s)\$", lambda m: keep(f"\\({html.escape(m.group(1))}\\)"), text)

    body = markdown.markdown(text, extensions=["tables", "fenced_code", "toc", "sane_lists"])
    body = re.sub(r"<p>(KORUNAN\d+PARCA)</p>", r"\1", body)
    return re.sub(r"KORUNAN(\d+)PARCA", lambda m: kept[int(m.group(1))], body)


def cover(details: argparse.Namespace) -> str:
    """The title page, or nothing when no author is given."""
    if not details.author:
        return ""
    rows = [("Hazırlayan", details.author), ("Öğrenci numarası", details.number), ("Ders", details.course),
            ("Danışman", details.advisor), ("GitHub adresi", details.repo), ("Tarih", details.date)]
    table = "".join(f"<tr><th>{label}</th><td>{html.escape(value)}</td></tr>" for label, value in rows if value)
    school = "<br>".join(html.escape(value) for value in (details.school, details.department) if value)
    return (f'<section class="cover"><div class="school">{school}</div><div class="title"><strong>Sentinel</strong>'
            "<span>Gerçek zamanlı merkezi sistem izleme, siber güvenlik ve anomali tespit platformu<br>"
            f"Teknik Proje Raporu</span></div><table>{table}</table></section>")


def main() -> None:
    parser = argparse.ArgumentParser(description="docs/RAPOR.md dosyasından PDF üretir.")
    for name, text in (("author", "Hazırlayanın adı; verilirse kapak sayfası eklenir"), ("number", "Öğrenci numarası"),
                       ("school", "Okul"), ("department", "Bölüm"), ("course", "Ders"), ("advisor", "Danışman"), ("repo", "GitHub adresi"),
                       ("date", "Tarih")):
        parser.add_argument(f"--{name}", default="", help=text)
    parser.add_argument("--output", type=Path, default=TARGET, help="Yazılacak dosya")
    details = parser.parse_args()
    target = details.output.resolve()

    page = PAGE.format(body=cover(details) + convert(SOURCE.read_text(encoding="utf-8")))
    with tempfile.TemporaryDirectory(prefix="sentinel-rapor-") as profile:
        # The page is written next to the report so that relative image paths resolve.
        printed = Path(profile) / "report.pdf"
        # Its name is its own: two runs at once must not print the cover page of one into the file of the other.
        page_file = SOURCE.with_name(f"{Path(profile).name}.html")
        page_file.write_text(page, encoding="utf-8")
        try:
            result = subprocess.run(  # noqa: S603 - fixed arguments
                [find_chrome(), "--headless=new", f"--user-data-dir={profile}", "--no-pdf-header-footer",
                 "--virtual-time-budget=20000", "--run-all-compositor-stages-before-draw",
                 f"--print-to-pdf={printed}", page_file.as_uri()],
                capture_output=True, text=True, timeout=180, check=False,
            )
        finally:
            page_file.unlink(missing_ok=True)
        if result.returncode != 0 or not printed.is_file():
            raise SystemExit("PDF üretilemedi:\n" + result.stderr[-1500:])
        shutil.copyfile(printed, target)
    print(f"Yazıldı: {target} ({target.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    sys.exit(main())
