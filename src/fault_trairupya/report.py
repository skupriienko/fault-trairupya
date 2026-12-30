"""Stark monochrome (#000000/#FFFFFF) deterministic ASCII, SVG, and HTML report renderer."""

from __future__ import annotations

import html
from typing import Any

from fault_trairupya.contracts import sanitize_payload_fail_closed


def _extract_stage_rows(cert: dict[str, Any]) -> list[tuple[str, str, str]]:
    stages = cert.get("stages")
    if isinstance(stages, dict):
        rows: list[tuple[str, str, str]] = []
        for name in ("trairupya", "belnap", "provenance"):
            st = stages.get(name)
            if isinstance(st, dict):
                rows.append(
                    (name.upper(), str(st.get("verdict", "BLACK")), _summarize_stage(name, st))
                )
        if rows:
            return rows
    verdict = str(cert.get("verdict", "BLACK"))
    detail = _summarize_single(cert)
    return [("CERTIFICATE", verdict, detail)]


def _list_len(st: dict[str, Any], key: str) -> int:
    val = st.get(key)
    return len(val) if isinstance(val, list) else 0


def _summarize_trairupya(st: dict[str, Any]) -> str:
    if st.get("verdict") == "WHITE":
        teks = _list_len(st, "tekmerion_predicates") + _list_len(st, "single_tekmeria")
        conjs = _list_len(st, "conjunctive_tekmeria")
        return f"tekmeria={teks} conjunctive={conjs}"
    het = st.get("primary_hetvabhasa")
    if not het:
        het = st.get("error_code") if st.get("error_code") else "FALLACY"
    cex = st.get("primary_counterexample")
    return f"hetvabhasa={het} cex={cex if cex else 'none'}"


def _summarize_stage(name: str, st: dict[str, Any]) -> str:
    if name == "trairupya":
        return _summarize_trairupya(st)
    if name == "belnap":
        b_cnt = _list_len(st, "both_conflicts")
        n_cnt = _list_len(st, "neither_gaps")
        f_cnt = _list_len(st, "false_defects")
        return f"both={b_cnt} neither={n_cnt} false={f_cnt}"
    cap = st.get("unattested_mincut_capacity", 0)
    dr = st.get("double_run_equal", False)
    mm = _list_len(st, "digest_mismatches")
    return f"double_run={dr} mincut={cap} mismatches={mm}"


def _summarize_single(cert: dict[str, Any]) -> str:
    if "tekmerion_predicates" in cert or "conjunctive_tekmeria" in cert:
        return _summarize_stage("trairupya", cert)
    if "both_conflicts" in cert:
        return _summarize_stage("belnap", cert)
    if "unattested_mincut_capacity" in cert:
        return _summarize_stage("provenance", cert)
    return f"ok={cert.get('ok', False)}"


def render_ascii_report(cert: dict[str, Any]) -> str:
    """Render a deterministic monochrome ASCII diagnostic triage certificate."""
    sanitize_payload_fail_closed(cert, label="report_certificate")
    verdict = "WHITE" if cert.get("verdict") == "WHITE" else "BLACK"
    receipt = str(cert.get("receipt_sha256", "unsealed"))
    rows = _extract_stage_rows(cert)
    border = "+" + "-" * 74 + "+"
    lines = [
        border,
        f"| FAULT-TRAIRUPYA DEDUCTIVE TRIAGE CERTIFICATE [{verdict}]{' ' * (26 - len(verdict))}|",
        border,
    ]
    for stage_name, st_verdict, summary in rows:
        cell = f" [{st_verdict:<5}] {stage_name:<11} : {summary}"
        clipped = cell[:74].ljust(74)
        lines.append(f"|{clipped}|")
    lines.append(border)
    rec_line = f" SHA-256: {receipt}"[:74].ljust(74)
    lines.append(f"|{rec_line}|")
    lines.append(border)
    return "\n".join(lines)


def render_svg_report(cert: dict[str, Any]) -> str:
    """Render a stark monochrome (#000000/#FFFFFF only) SVG triage certificate."""
    sanitize_payload_fail_closed(cert, label="report_certificate")
    verdict = "WHITE" if cert.get("verdict") == "WHITE" else "BLACK"
    receipt = html.escape(str(cert.get("receipt_sha256", "unsealed")))
    rows = _extract_stage_rows(cert)
    height = 130 + 32 * len(rows)
    hdr_bg = "#FFFFFF" if verdict == "WHITE" else "#000000"
    hdr_fg = "#000000" if verdict == "WHITE" else "#FFFFFF"
    svg_lines = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="760" height="{height}" '
            f'viewBox="0 0 760 {height}">'
        ),
        (
            f'  <rect x="1" y="1" width="758" height="{height - 2}" fill="#FFFFFF" '
            'stroke="#000000" stroke-width="2"/>'
        ),
        (
            f'  <rect x="1" y="1" width="758" height="48" fill="{hdr_bg}" '
            'stroke="#000000" stroke-width="2"/>'
        ),
        (
            f'  <text x="18" y="31" font-family="monospace" font-size="16" font-weight="bold" '
            f'fill="{hdr_fg}">FAULT-TRAIRUPYA CERTIFICATE [{verdict}]</text>'
        ),
    ]
    y = 78
    for stage_name, st_verdict, summary in rows:
        esc = html.escape(f"[{st_verdict}] {stage_name}: {summary}")
        svg_lines.append(
            f'  <text x="18" y="{y}" font-family="monospace" font-size="13" '
            f'fill="#000000">{esc}</text>'
        )
        y += 32
    svg_lines.append(
        f'  <line x1="1" y1="{height - 38}" x2="759" y2="{height - 38}" '
        'stroke="#000000" stroke-width="1"/>'
    )
    svg_lines.append(
        f'  <text x="18" y="{height - 14}" font-family="monospace" font-size="12" '
        f'fill="#000000">SHA-256: {receipt}</text>'
    )
    svg_lines.append("</svg>")
    return "\n".join(svg_lines)


def render_html_report(cert: dict[str, Any]) -> str:
    """Render a self-contained stark monochrome (#000000/#FFFFFF) HTML5 triage certificate."""
    svg = render_svg_report(cert)
    verdict = "WHITE" if cert.get("verdict") == "WHITE" else "BLACK"
    receipt = html.escape(str(cert.get("receipt_sha256", "unsealed")))
    rows = _extract_stage_rows(cert)
    tr_html = "\n".join(
        f"<tr><td>{html.escape(n)}</td><td>{html.escape(v)}</td><td>{html.escape(s)}</td></tr>"
        for n, v, s in rows
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f"<title>fault-trairupya [{verdict}]</title>"
        "<style>"
        "body{background:#FFFFFF;color:#000000;font-family:monospace;margin:24px;}"
        "table{border-collapse:collapse;width:760px;margin-top:16px;}"
        "th,td{border:2px solid #000000;padding:8px;text-align:left;"
        "background:#FFFFFF;color:#000000;}"
        "th{background:#000000;color:#FFFFFF;}"
        "</style></head><body>\n"
        f"{svg}\n"
        "<table><thead><tr><th>Stage</th><th>Verdict</th><th>Evidence Summary</th></tr></thead>"
        f"<tbody>{tr_html}</tbody></table>\n"
        f"<p>Receipt SHA-256: <code>{receipt}</code></p>"
        "</body></html>"
    )


def render_report(cert: dict[str, Any], *, fmt: str = "ascii") -> str:
    """Render a diagnostic triage certificate in 'ascii', 'svg', or 'html' format."""
    norm = fmt.strip().lower()
    if norm == "ascii":
        return render_ascii_report(cert)
    if norm == "svg":
        return render_svg_report(cert)
    if norm == "html":
        return render_html_report(cert)
    raise ValueError(f"unsupported report format: {fmt}")
