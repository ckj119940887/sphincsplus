#!/usr/bin/env python3
"""
Convert docs/sphincs_plus_workflow.md to a printable HTML file, then drive
google-chrome --headless to render it to PDF.

Run from this directory:
    python3 build_pdf.py

Output: docs/sphincs_plus_workflow.html, docs/sphincs_plus_workflow.pdf
"""
from __future__ import annotations
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import markdown  # type: ignore

HERE = Path(__file__).resolve().parent
MD   = HERE / "sphincs_plus_workflow.md"
HTML = HERE / "sphincs_plus_workflow.html"
PDF  = HERE / "sphincs_plus_workflow.pdf"


def strip_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Strip a YAML-ish front-matter block and return (meta, body)."""
    meta: dict[str, str] = {}
    if not text.startswith("---"):
        return meta, text
    end = text.find("\n---", 3)
    if end == -1:
        return meta, text
    block = text[3:end].strip()
    body = text[end + 4:].lstrip("\n")
    for line in block.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, body


CSS = r"""
@page {
    size: A4;
    margin: 18mm 16mm 18mm 16mm;
}
html, body {
    /* Use the locally available CJK-capable font if installed. */
    font-family: "Noto Sans CJK SC", "Source Han Sans SC", "DejaVu Sans", sans-serif;
    font-size: 11pt;
    line-height: 1.45;
    color: #222;
}
h1, h2, h3 { color: #1a1a1a; }
h1 { font-size: 22pt; margin-top: 0; }
h2 { font-size: 16pt; border-bottom: 1px solid #ccc; padding-bottom: 4px; margin-top: 28px; }
h3 { font-size: 13pt; margin-top: 22px; }
p  { margin: 8px 0; }
ul, ol { margin: 6px 0 6px 1.5em; }
a  { color: #1a5fb4; text-decoration: none; }
code {
    font-family: "DejaVu Sans Mono", "Consolas", monospace;
    font-size: 9.5pt;
    background: #f3f3f3;
    padding: 1px 4px;
    border-radius: 3px;
}
pre {
    font-family: "DejaVu Sans Mono", "Consolas", monospace;
    font-size: 9pt;
    background: #f6f8fa;
    border: 1px solid #e4e4e4;
    padding: 10px 12px;
    border-radius: 4px;
    overflow-x: hidden;
    white-space: pre;
    page-break-inside: avoid;
}
pre code {
    background: transparent;
    padding: 0;
    font-size: 9pt;
}
table {
    border-collapse: collapse;
    margin: 10px 0;
    font-size: 10pt;
}
th, td {
    border: 1px solid #d0d0d0;
    padding: 4px 8px;
    text-align: left;
}
th { background: #f3f3f3; }
blockquote {
    border-left: 3px solid #b8b8b8;
    margin: 10px 0;
    padding: 4px 12px;
    color: #444;
    background: #fafafa;
}
.title-block {
    text-align: center;
    margin-bottom: 32px;
    padding-bottom: 12px;
    border-bottom: 2px solid #888;
}
.title-block .title    { font-size: 26pt; font-weight: bold; }
.title-block .subtitle { font-size: 14pt; color: #555; margin-top: 6px; }
.title-block .author   { font-size: 11pt; color: #777; margin-top: 6px; }
"""


def build_html(md_path: Path, html_path: Path) -> None:
    text = md_path.read_text(encoding="utf-8")
    meta, body = strip_frontmatter(text)

    md = markdown.Markdown(
        extensions=["fenced_code", "tables", "sane_lists", "toc"],
        output_format="html5",
    )
    body_html = md.convert(body)

    title_block = ""
    if meta:
        title = meta.get("title", "")
        sub   = meta.get("subtitle", "")
        auth  = meta.get("author", "")
        title_block = (
            '<div class="title-block">'
            + (f'<div class="title">{title}</div>' if title else "")
            + (f'<div class="subtitle">{sub}</div>' if sub else "")
            + (f'<div class="author">{auth}</div>' if auth else "")
            + "</div>"
        )

    html = (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        f"<title>{meta.get('title', md_path.stem)}</title>"
        f"<style>{CSS}</style>"
        "</head><body>"
        + title_block
        + body_html
        + "</body></html>"
    )
    html_path.write_text(html, encoding="utf-8")


def render_pdf(html_path: Path, pdf_path: Path) -> None:
    chrome = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        raise SystemExit("ERROR: no chrome/chromium found in PATH")

    cmd = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}",
        html_path.as_uri(),
    ]
    print("$", " ".join(cmd))
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr, file=sys.stderr)
        raise SystemExit(f"chrome exited with {res.returncode}")


def main() -> None:
    # Optional CLI arg: a markdown filename (relative to this dir or absolute).
    # Without it, default to the main workflow document.
    if len(sys.argv) > 1:
        md = Path(sys.argv[1])
        if not md.is_absolute():
            md = HERE / md
        html = md.with_suffix(".html")
        pdf = md.with_suffix(".pdf")
    else:
        md, html, pdf = MD, HTML, PDF

    if not md.exists():
        raise SystemExit(f"missing source: {md}")
    build_html(md, html)
    print(f"wrote HTML: {html}  ({html.stat().st_size} bytes)")
    render_pdf(html, pdf)
    print(f"wrote PDF : {pdf}   ({pdf.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
