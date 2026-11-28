"""restoreproof komut satırı.

    # 1) yedeğin alındığı kaynak ağaçtan manifesto üret
    restoreproof baseline /etc --out etc-manifest.json

    # 2) yedeği gerçekten geri yükle ve kanıtla
    restoreproof verify yedek.tar.gz --manifest etc-manifest.json

    # 3) cron'a koy
    restoreproof cron --archive /backup/daily.tar.gz --manifest /root/m.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List

from .drill import (
    STATUS_BROKEN,
    STATUS_MISMATCH,
    STATUS_NO_MANIFEST,
    STATUS_PROVEN,
    STATUS_UNSAFE,
    Drill,
    exit_code,
    run_drill,
)
from .manifest import Manifest, build_manifest

COLORS = {"proven": "\033[92m", "no_manifest": "\033[93m",
          "mismatch": "\033[91m", "unsafe": "\033[95m", "broken": "\033[91m"}
RESET = "\033[0m"

STATUS_LABEL = {
    STATUS_PROVEN: "KANITLANDI",
    STATUS_NO_MANIFEST: "BÜTÜNLÜK OK (içerik doğrulanmadı)",
    STATUS_MISMATCH: "İÇERİK FARKLI",
    STATUS_UNSAFE: "GÜVENSİZ ARŞİV",
    STATUS_BROKEN: "BOZUK ARŞİV",
}


def _c(text: str, status: str, on: bool) -> str:
    return f"{COLORS.get(status, '')}{text}{RESET}" if on else text


def _human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024.0
    return f"{n} B"


def render_console(d: Drill, *, color: bool = True) -> str:
    lines: List[str] = []
    tag = _c(f"[{STATUS_LABEL.get(d.status, d.status)}]", d.status, color)
    lines.append(f"{tag}  {d.archive}")
    lines.append("")
    lines.append(f"  biçim        : {d.archive_format}")
    lines.append(f"  arşiv boyutu : {_human_bytes(d.archive_bytes)} "
                 f"({d.members} üye)")
    lines.append(f"  çıkarılan    : {d.extracted_files} dosya, "
                 f"{_human_bytes(d.extracted_bytes)}")
    if d.expected_files:
        lines.append(f"  beklenen     : {d.expected_files} dosya, "
                     f"{_human_bytes(d.expected_bytes)}")
        lines.append(f"  eşleşen      : {d.matched} "
                     f"(%{d.coverage * 100:.1f})")
    lines.append(f"  süre         : {d.duration_s:.2f} sn")

    if d.differences:
        lines.append("")
        lines.append("  FARKLAR:")
        for diff in d.differences[:20]:
            lines.append(f"    [{diff.kind:8}] {diff.path}")
            if diff.detail:
                lines.append(f"               {diff.detail}")
        if len(d.differences) > 20:
            lines.append(f"    ... ve {len(d.differences) - 20} fark daha")

    if d.rejected:
        lines.append("")
        lines.append("  REDDEDİLEN ÜYELER (hedef dışına yazma denemesi):")
        for name in d.rejected[:10]:
            lines.append(f"    {name}")

    if d.skipped:
        lines.append(f"\n  atlanan (bağ/aygıt): {len(d.skipped)}")

    for w in d.warnings:
        lines.append(f"\n  uyarı: {w}")
    for e in d.errors:
        lines.append(f"\n  HATA : {e}")
    return "\n".join(lines)


def render_html(d: Drill, title: str = "Geri yükleme tatbikatı") -> str:
    s = d.summary
    rows = []
    for diff in d.differences[:500]:
        rows.append(
            f"<tr class='{diff.kind}'><td>{diff.kind}</td>"
            f"<td class='mono'>{_esc(diff.path)}</td>"
            f"<td>{_esc(diff.detail)}</td></tr>")
    verdict = "KANITLANDI" if d.proven else "BAŞARISIZ"
    color_map = {"proven": "#36d6b4", "no_manifest": "#ffb03a",
                 "mismatch": "#ff5c5c", "unsafe": "#ff2d78", "broken": "#ff5c5c"}
    col = color_map.get(d.status, "#ff5c5c")
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
body{{font:14px/1.55 ui-sans-serif,system-ui,-apple-system,sans-serif;background:#0b0f16;color:#d5dee8;margin:0;padding:28px}}
h1{{font-size:20px;margin:0 0 4px}}
.verdict{{font-size:26px;font-weight:800;color:{col};margin:12px 0}}
.sub{{color:#6b7d92;margin-bottom:18px;font-size:13px;word-break:break-all}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}}
.card{{background:#131b26;border:1px solid #20303f;border-radius:10px;padding:12px 16px}}
.card .k{{color:#6b7d92;font-size:11px;text-transform:uppercase}}
.card .v{{font-size:20px;font-weight:700;color:#fff}}
table{{width:100%;border-collapse:collapse;background:#131b26;border-radius:10px;overflow:hidden;font-size:13px}}
th{{text-align:left;padding:9px 10px;background:#0f1721;color:#6b7d92;font-size:11px;text-transform:uppercase}}
td{{padding:7px 10px;border-top:1px solid #1b2735}}
tr.missing td:first-child{{border-left:3px solid #ff5c5c;color:#ff5c5c}}
tr.modified td:first-child{{border-left:3px solid #ffb03a;color:#ffb03a}}
tr.extra td:first-child{{border-left:3px solid #4da3ff;color:#4da3ff}}
.mono{{font-family:ui-monospace,Menlo,monospace;font-size:12px}}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="sub">{_esc(d.archive)}</div>
<div class="verdict">{verdict} — {STATUS_LABEL.get(d.status, d.status)}</div>
<div class="grid">
<div class="card"><div class="k">biçim</div><div class="v">{_esc(d.archive_format)}</div></div>
<div class="card"><div class="k">çıkarılan dosya</div><div class="v">{d.extracted_files}</div></div>
<div class="card"><div class="k">beklenen</div><div class="v">{d.expected_files or '-'}</div></div>
<div class="card"><div class="k">kapsam</div><div class="v">%{d.coverage * 100:.0f}</div></div>
<div class="card"><div class="k">süre</div><div class="v">{d.duration_s:.1f}<small>s</small></div></div>
<div class="card"><div class="k">fark</div><div class="v">{len(d.differences)}</div></div>
</div>
<table><thead><tr><th>tür</th><th>yol</th><th>detay</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="3">fark yok</td></tr>'}</tbody></table>
</body></html>"""


def _esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


# ---------------------------------------------------------------------------
# komutlar
# ---------------------------------------------------------------------------
def cmd_baseline(args) -> int:
    man = build_manifest(args.source, exclude=args.exclude or [])
    if not man.entries:
        print("hata: kaynakta hiç dosya bulunamadı", file=sys.stderr)
        return 2
    man.save(args.out)
    print(f"manifesto yazıldı: {args.out}")
    print(f"  {len(man.entries)} dosya · {_human_bytes(man.total_bytes)}")
    print(f"  kaynak: {man.root}")
    return 0


def cmd_verify(args) -> int:
    manifest = None
    if args.manifest:
        try:
            manifest = Manifest.load(args.manifest)
        except (OSError, ValueError) as exc:
            print(f"hata: manifesto okunamadı: {exc}", file=sys.stderr)
            return 2
    elif not args.no_content_check:
        # manifesto yoksa uyar ama devam et
        pass

    drill = run_drill(args.archive, manifest=manifest, keep=args.keep,
                      check_mode=args.check_mode,
                      allow_unsafe=args.allow_unsafe)

    if args.json:
        print(json.dumps(drill.to_dict(), ensure_ascii=False, indent=1))
    else:
        on = sys.stdout.isatty() and not args.no_color
        print(render_console(drill, color=on))

    if args.html:
        Path(args.html).write_text(render_html(drill, args.title), encoding="utf-8")
        print(f"\nHTML rapor: {args.html}", file=sys.stderr)

    code = exit_code(drill)
    if args.strict and code == 0 and drill.status == STATUS_NO_MANIFEST:
        print("\nhata: --strict modunda manifesto zorunlu", file=sys.stderr)
        return 1
    return code


def cmd_cron(args) -> int:
    """cron satırı önerir."""
    exe = "python -m restoreproof"
    manifest_part = f" --manifest {args.manifest}" if args.manifest else ""
    report = f" --json > /var/log/restoreproof-$(date +\\%F).json"
    print("# /etc/crontab veya root crontab'a ekleyin (haftalık, Pazar 03:00):")
    print(f"0 3 * * 0 root cd {args.workdir} && {exe} verify "
          f"{args.archive}{manifest_part}{report}")
    print("#")
    print("# Çıkış kodları: 0=kanıtlandı, 1=içerik farklı, 2=güvensiz, 3=bozuk")
    return 0


def cmd_formats(args) -> int:
    from .archive import MAGIC
    print("desteklenen arşiv biçimleri:")
    for _magic, name in MAGIC:
        print(f"  {name}")
    print("  tar (ustar)")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="restoreproof",
        description="Yedeğin gerçekten geri yüklenebildiğini kanıtla")
    sub = p.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("baseline", help="kaynak ağaçtan manifesto üret")
    b.add_argument("source", help="yedeklenen dizin")
    b.add_argument("--out", required=True, help="manifesto JSON dosyası")
    b.add_argument("--exclude", nargs="*", default=[], help="glob kalıpları")
    b.set_defaults(func=cmd_baseline)

    v = sub.add_parser("verify", help="geri yükleme tatbikatı yap")
    v.add_argument("archive", help="yedek arşivi (tar/tar.gz/tar.bz2/tar.xz/zip)")
    v.add_argument("--manifest", help="beklenen içerik manifestosu")
    v.add_argument("--json", action="store_true")
    v.add_argument("--html", help="HTML rapor dosyası")
    v.add_argument("--title", default="Geri yükleme tatbikatı")
    v.add_argument("--keep", action="store_true", help="geçici dizini silme")
    v.add_argument("--check-mode", action="store_true",
                   help="dosya izinlerini de karşılaştır")
    v.add_argument("--allow-unsafe", action="store_true",
                   help="path traversal bulunsa da devam et (TEHLİKELİ)")
    v.add_argument("--no-content-check", action="store_true",
                   help="manifesto olmadan yalnızca bütünlük kontrolü")
    v.add_argument("--strict", action="store_true",
                   help="manifesto yoksa hata kodu döndür")
    v.add_argument("--no-color", action="store_true")
    v.set_defaults(func=cmd_verify)

    c = sub.add_parser("cron", help="cron satırı öner")
    c.add_argument("archive")
    c.add_argument("--manifest")
    c.add_argument("--workdir", default=".")
    c.set_defaults(func=cmd_cron)

    f = sub.add_parser("formats", help="desteklenen biçimleri listele")
    f.set_defaults(func=cmd_formats)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
