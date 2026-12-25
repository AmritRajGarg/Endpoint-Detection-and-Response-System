"""Self-contained investigation downloads from one consistent database snapshot."""
from datetime import datetime
import html
import io
import json
import textwrap

from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.pagesizes import A4


def stamp(ts):
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def entries(case):
    yield "Incident scope", f"{case['cluster']}\n{stamp(case['opened'])} · {case['status']}"
    if case["missing"]:
        yield "Expired event IDs", ", ".join(map(str,case["missing"]))
    for row in case["timeline"]:
        title = f"{stamp(row['ts'])}   {row['kind']} #{row['id']}"
        yield title, json.dumps({k:v for k,v in row.items() if k not in {"ts","kind","id"}},
                                indent=2,ensure_ascii=False)


def render(case, kind):
    title = f"Vigil | Incident #{case['id']}"
    if kind == "json":
        return json.dumps(case, indent=2, ensure_ascii=False).encode(), "application/json"
    if kind == "html":
        body = "".join(f"<h2>{html.escape(k)}</h2><pre>{html.escape(v)}</pre>" for k,v in entries(case))
        page = f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
        <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
        <title>{title}</title><style>body{{max-width:880px;margin:3em auto;padding:0 20px;
        font:16px/1.6 system-ui;color:#183147}}h2{{font-size:16px;color:#12685c;border-top:1px solid #cad8e0;
        padding-top:1em}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}</style>
        <h1>{title}</h1><p>Confidential endpoint evidence</p>{body}"""
        return page.encode(), "text/html"
    if kind != "pdf":
        raise ValueError("Choose json, html or pdf.")
    output = io.BytesIO()
    pdf = Canvas(output, pagesize=A4)
    pdf.setTitle(title)

    def header():
        pdf.setFillColorRGB(.07,.15,.22)
        pdf.rect(0,777,A4[0],65,fill=1,stroke=0)
        pdf.setFillColorRGB(1,1,1)
        pdf.setFont("Helvetica-Bold",16)
        pdf.drawString(36,801,title)
        pdf.setFont("Helvetica",10)
        pdf.drawRightString(555,801,f"Confidential    /    {pdf.getPageNumber()}")
        return 752

    y = header()
    for heading, value in entries(case):
        if y < 96:
            pdf.showPage()
            y = header()
        pdf.setFillColorRGB(.04,.4,.35)
        pdf.setFont("Helvetica-Bold",11)
        pdf.drawString(36,y,heading)
        y -= 19
        for line in value.encode("cp1252","backslashreplace").decode("cp1252").splitlines():
            for part in textwrap.wrap(line,94,replace_whitespace=False,drop_whitespace=False) or [""]:
                if y < 40:
                    pdf.showPage()
                    y = header()
                pdf.setFillColorRGB(.07,.15,.22)
                pdf.setFont("Courier",9)
                pdf.drawString(36,y,part)
                y -= 12
        y -= 10
    pdf.save()
    return output.getvalue(), "application/pdf"
