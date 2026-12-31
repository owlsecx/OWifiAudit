from __future__ import annotations

import html

# ═══════════════════════════════════════════════════════════════
#  HTML REPORT PARTS
# ═══════════════════════════════════════════════════════════════

SEVERITY_HEX = {"critical": "#a01c1c", "high": "#d03b3b", "medium": "#d9822b",
                "low": "#c9a227", "info": "#8a8984", "good": "#2e9e4f"}

HTML_STYLE = """
:root{--bg:#f4f4f2;--surface:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--muted:#6f6e69;--line:#e2e1dc;--brand:#0e7c86;--chip:#efeeea}
@media (prefers-color-scheme:dark){:root{--bg:#111110;--surface:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--muted:#98978f;--line:#2e2e2b;--brand:#3fc1cc;--chip:#262624}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 48px}h1{margin:0;font-size:22px}h1 span{color:var(--brand)}
h2{font-size:16px;margin:26px 0 10px}.meta{color:var(--ink2);font-size:13px;margin:6px 0 20px}.meta b{color:var(--ink)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile,.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--ink2);font-size:12px}.tile .v{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}.tile .s{color:var(--muted);font-size:12px}
.bar{display:grid;grid-template-columns:110px 1fr 48px;align-items:center;gap:10px;margin:6px 0;font-size:13px}
.bar i{display:block;height:12px;border-radius:0 4px 4px 0;background:var(--brand);min-width:2px}.bar b{text-align:right;font-weight:400;font-variant-numeric:tabular-nums}
.tools{display:flex;gap:8px;margin-bottom:10px}.tools input{flex:1;background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600;white-space:nowrap}table.sort th{cursor:pointer;user-select:none}tr:last-child td{border-bottom:0}
td.n{white-space:nowrap;font-variant-numeric:tabular-nums}td.b{font-family:ui-monospace,Consolas,monospace;font-size:12px;overflow-wrap:anywhere;min-width:220px}
.chip{display:inline-flex;align-items:center;gap:6px;background:var(--chip);border-radius:12px;padding:2px 9px;font-size:12px;margin:0 4px 4px 0}
.chip::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}
.path{margin:8px 0;line-height:2}.path b{background:var(--chip);border-radius:8px;padding:3px 8px;font-weight:500}.path i{font-style:normal;color:var(--muted);font-size:12px;margin:0 4px}
details{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:10px 16px;margin:8px 0}summary{cursor:pointer;font-weight:600}details p{margin:8px 0}
footer{color:var(--muted);font-size:12px;margin-top:26px}
@media print{.tools{display:none}body{background:#fff}}
"""

HTML_SCRIPT = """
document.querySelectorAll('table.sort').forEach(function(t){var b=t.tBodies[0];
t.querySelectorAll('th').forEach(function(h,i){var up=false;h.addEventListener('click',function(){up=!up;
Array.from(b.rows).sort(function(x,y){var c=x.cells[i].textContent.localeCompare(y.cells[i].textContent,undefined,{numeric:true});return up?c:-c})
.forEach(function(r){b.appendChild(r)})})})});
var q=document.getElementById('q');if(q)q.addEventListener('input',function(){var s=q.value.toLowerCase();
document.querySelectorAll('table.find tbody tr, details.find').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(s)<0?'none':''})});
"""


def html_page(tool, version, credit, title, meta, body, note=""):
    """Complete page. meta: (label, value) pairs; body: ready HTML."""
    e = html.escape
    info = "<br>".join(f"{e(str(k))}: <b>{e(str(v))}</b>" for k, v in meta)
    return (f'<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f"<title>{e(tool)} — {e(title)}</title><style>{HTML_STYLE}</style></head><body><main>\n"
            f'<h1><span>{e(tool)}</span> — {e(title)}</h1><div class="meta">{info}</div>\n{body}\n'
            f"<footer>{e(tool)} {e(version)} · {e(credit)}{' — ' + e(note) if note else ''}</footer>\n"
            f"</main><script>{HTML_SCRIPT}</script></body></html>\n")


def html_tiles(tiles):
    """tiles: (label, value, note)."""
    return '<section class="tiles">' + "".join(
        f'<div class="tile"><div class="k">{html.escape(str(k))}</div><div class="v">{html.escape(str(v))}</div>'
        f'<div class="s">{html.escape(str(s))}</div></div>' for k, v, s in tiles) + "</section>\n"


def html_bars(title, pairs, top=None):
    """Bar per (label, number); top is the full-width value."""
    top = top or max([n for _, n in pairs] or [1]) or 1
    return f'<h2>{html.escape(title)}</h2><div class="card">' + "".join(
        f'<div class="bar"><span>{html.escape(str(k))}</span><span>'
        + (f'<i style="width:{n * 100 / top:.1f}%"></i>' if n else "") + f"</span><b>{n:g}</b></div>"
        for k, n in pairs) + "</div>\n"


def html_chip(text, severity="info"):
    return (f'<span class="chip" style="--c:{SEVERITY_HEX.get(severity, SEVERITY_HEX["info"])}">'
            f"{html.escape(str(text))}</span>")


def html_table(headers, rows, find=False):
    """rows: cells as text, or (html, css class) for ready HTML."""
    def cell(c):
        return f'<td class="{c[1]}">{c[0]}</td>' if isinstance(c, tuple) else f"<td>{html.escape(str(c))}</td>"
    return (f'<div class="wrap"><table class="sort{" find" if find else ""}"><thead><tr>'
            + "".join(f"<th>{html.escape(h)}</th>" for h in headers) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(cell(c) for c in r) + "</tr>\n" for r in rows)
            + "</tbody></table></div>\n")


def html_search(placeholder):
    return (f'<div class="tools"><input id="q" type="search" placeholder="{html.escape(placeholder)}" '
            f'aria-label="Filter"></div>\n')
