"""restoreproof testleri.

Ağ bağımsız: arşivler test sırasında üretilir.
"""

import io
import json
import os
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from restoreproof.archive import (
    ArchiveError,
    UnsafeArchive,
    _safe_join,
    detect_format,
    extract_safe,
    list_archive,
)
from restoreproof.drill import (
    STATUS_BROKEN,
    STATUS_MISMATCH,
    STATUS_NO_MANIFEST,
    STATUS_PROVEN,
    STATUS_UNSAFE,
    compare_tree,
    exit_code,
    run_drill,
)
from restoreproof.manifest import (
    DEFAULT_IGNORE,
    Manifest,
    build_manifest,
    hash_file,
    walk_tree,
)


# ---- yardımcılar -----------------------------------------------------------
def make_tree(root: Path) -> Path:
    (root / "conf").mkdir(parents=True, exist_ok=True)
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "conf" / "app.conf").write_text("server config\n")
    (root / "data" / "db.sql").write_text("database dump\n")
    (root / "README.md").write_text("readme\n")
    return root


def make_tar(src: Path, out: Path, members=None) -> Path:
    """Kaynak dizini tar'a çevirir; members verilirse elle yazılır."""
    if members is None:
        with tarfile.open(out, "w:gz") as tf:
            for entry in sorted(src.rglob("*")):
                # recursive=False şart: aksi halde dizin eklenince içi de
                # eklenir ve aynı dosya arşive iki kez girer
                tf.add(entry, arcname=str(entry.relative_to(src)),
                       recursive=False)
        return out
    with tarfile.open(out, "w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return out


def make_zip(src: Path, out: Path) -> Path:
    with zipfile.ZipFile(out, "w") as zf:
        for entry in sorted(src.rglob("*")):
            if entry.is_file():
                zf.write(entry, arcname=str(entry.relative_to(src)))
    return out


# ---- biçim tespiti --------------------------------------------------------
def test_detect_tar_gz(tmp_path):
    src = make_tree(tmp_path / "s")
    p = make_tar(src, tmp_path / "a.tar.gz")
    assert detect_format(str(p)) == "tar.gz"


def test_detect_zip(tmp_path):
    src = make_tree(tmp_path / "s")
    p = make_zip(src, tmp_path / "a.zip")
    assert detect_format(str(p)) == "zip"


def test_detect_plain_tar(tmp_path):
    src = make_tree(tmp_path / "s")
    out = tmp_path / "a.tar"
    with tarfile.open(out, "w") as tf:
        for e in src.rglob("*"):
            tf.add(e, arcname=str(e.relative_to(src)), recursive=False)
    assert detect_format(str(out)) == "tar"


def test_detect_unknown(tmp_path):
    p = tmp_path / "a.bin"
    p.write_bytes(b"bu bir arsiv degil")
    with pytest.raises(ArchiveError):
        detect_format(str(p))


# ---- güvenlik: path traversal --------------------------------------------
@pytest.mark.parametrize("name", [
    "../kacak.txt", "../../etc/x", "/tmp/mutlak.txt", "a/../../x",
])
def test_safe_join_rejects_traversal(name):
    with pytest.raises(UnsafeArchive):
        _safe_join("/tmp/hedef", name)


def test_safe_join_accepts_normal():
    assert _safe_join("/tmp/hedef", "a/b.txt") == "/tmp/hedef/a/b.txt"


def test_safe_join_allows_dot_root():
    # `tar czf x .` kök girdisi zararsız
    assert _safe_join("/tmp/hedef", ".") == "/tmp/hedef"


def test_extract_rejects_traversal_members(tmp_path):
    arch = make_tar(tmp_path, tmp_path / "kotu.tar", members=[
        ("../kacak.txt", b"pwned"),
        ("/tmp/mutlak.txt", b"pwned"),
        ("normal.txt", b"legit"),
    ])
    dest = tmp_path / "restore"
    res = extract_safe(str(arch), str(dest))
    assert len(res.rejected) == 2
    assert res.files == 1
    assert (dest / "normal.txt").exists()
    # hedef dışına hiçbir şey yazılmadı
    assert not (tmp_path / "kacak.txt").exists()


def test_run_drill_marks_traversal_unsafe(tmp_path):
    arch = make_tar(tmp_path, tmp_path / "kotu.tar", members=[
        ("../kacak.txt", b"x"),
        ("ok.txt", b"y"),
    ])
    drill = run_drill(str(arch))
    assert drill.status == STATUS_UNSAFE
    assert exit_code(drill) == 2
    assert drill.rejected


def test_absolute_path_rejected(tmp_path):
    arch = make_tar(tmp_path, tmp_path / "a.tar", members=[
        ("/etc/kotu.conf", b"x"),
    ])
    drill = run_drill(str(arch))
    assert drill.status == STATUS_UNSAFE


# ---- listeleme -----------------------------------------------------------
def test_list_tar(tmp_path):
    src = make_tree(tmp_path / "s")
    p = make_tar(src, tmp_path / "a.tar.gz")
    res = list_archive(str(p))
    assert len(res.files) == 3
    assert res.total_bytes > 0


def test_list_zip(tmp_path):
    src = make_tree(tmp_path / "s")
    p = make_zip(src, tmp_path / "a.zip")
    res = list_archive(str(p))
    assert len(res.files) == 3


def test_list_missing():
    with pytest.raises(ArchiveError):
        detect_format("/tmp/yok-arşiv-12345.tar.gz")


# ---- manifesto -----------------------------------------------------------
def test_build_manifest(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    assert len(man.entries) == 3
    assert "conf/app.conf" in man.entries
    assert man.total_bytes > 0


def test_manifest_roundtrip(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    p = tmp_path / "m.json"
    man.save(str(p))
    back = Manifest.load(str(p))
    assert back.entries.keys() == man.entries.keys()
    assert back.entries["README.md"].sha256 == man.entries["README.md"].sha256


def test_manifest_ignores_appledouble(tmp_path):
    src = make_tree(tmp_path / "s")
    (src / "._README.md").write_bytes(b"\x00\x05\x16\x07")   # macOS AppleDouble
    (src / ".DS_Store").write_bytes(b"junk")
    man = build_manifest(str(src))
    assert "._README.md" not in man.entries
    assert ".DS_Store" not in man.entries
    assert len(man.entries) == 3


def test_manifest_exclude(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src), exclude=["*.md"])
    assert "README.md" not in man.entries


def test_walk_tree_skips_symlinks(tmp_path):
    src = make_tree(tmp_path / "s")
    try:
        (src / "link.txt").symlink_to(src / "README.md")
    except (OSError, NotImplementedError):
        pytest.skip("symlink desteklenmiyor")
    files = [rel for _full, rel in walk_tree(str(src))]
    assert "link.txt" not in files


def test_hash_file(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"abc")
    assert hash_file(str(p)) == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_manifest_from_bad_data():
    m = Manifest.from_dict({"files": [{"path": "a"}, {"bozuk": 1}]})
    assert len(m.entries) == 0


# ---- tatbikat ------------------------------------------------------------
def test_drill_proven(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    arch = make_tar(src, tmp_path / "a.tar.gz")
    drill = run_drill(str(arch), manifest=man)
    assert drill.status == STATUS_PROVEN
    assert drill.proven
    assert exit_code(drill) == 0
    assert drill.coverage == 1.0


def test_drill_zip_proven(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    arch = make_zip(src, tmp_path / "a.zip")
    drill = run_drill(str(arch), manifest=man)
    assert drill.status == STATUS_PROVEN


def test_drill_missing_file_mismatch(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    # yedek al, sonra bir dosya kaybolsun (eksik yedek simülasyonu)
    partial = tmp_path / "partial"
    partial.mkdir()
    (partial / "README.md").write_text("readme\n")
    arch = make_tar(partial, tmp_path / "a.tar.gz")
    drill = run_drill(str(arch), manifest=man)
    assert drill.status == STATUS_MISMATCH
    assert exit_code(drill) == 1
    kinds = {d.kind for d in drill.differences}
    assert "missing" in kinds


def test_drill_modified_file(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    (src / "README.md").write_text("DEĞİŞTİRİLMİŞ\n")
    arch = make_tar(src, tmp_path / "a.tar.gz")
    drill = run_drill(str(arch), manifest=man)
    assert drill.status == STATUS_MISMATCH
    assert any(d.kind == "modified" for d in drill.differences)


def test_drill_extra_file_is_mismatch(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    (src / "fazladan.txt").write_text("yeni\n")
    arch = make_tar(src, tmp_path / "a.tar.gz")
    drill = run_drill(str(arch), manifest=man)
    assert drill.status == STATUS_MISMATCH
    assert any(d.kind == "extra" for d in drill.differences)


def test_drill_no_manifest(tmp_path):
    src = make_tree(tmp_path / "s")
    arch = make_tar(src, tmp_path / "a.tar.gz")
    drill = run_drill(str(arch))
    assert drill.status == STATUS_NO_MANIFEST
    assert exit_code(drill) == 0
    assert drill.warnings   # "içerik doğrulanmadı" uyarısı


def test_drill_broken_archive(tmp_path):
    p = tmp_path / "bozuk.tar.gz"
    p.write_bytes(b"\x1f\x8b\x08\x00kesik veri")
    drill = run_drill(str(p))
    assert drill.status == STATUS_BROKEN
    assert exit_code(drill) == 3


def test_drill_missing_archive(tmp_path):
    drill = run_drill(str(tmp_path / "yok.tar.gz"))
    assert drill.status == STATUS_BROKEN
    assert drill.errors


def test_drill_does_not_leak_tmpdir(tmp_path):
    """Tatbikat sonrası geçici dizin silinmeli."""
    import tempfile
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    arch = make_tar(src, tmp_path / "a.tar.gz")
    before = set(os.listdir(tempfile.gettempdir()))
    run_drill(str(arch), manifest=man)
    after = set(os.listdir(tempfile.gettempdir()))
    leftover = [d for d in (after - before) if d.startswith("restoreproof-")]
    assert not leftover


def test_drill_summary_shape(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    arch = make_tar(src, tmp_path / "a.tar.gz")
    s = run_drill(str(arch), manifest=man).summary
    assert s["status"] == STATUS_PROVEN
    assert s["proven"] is True
    assert s["coverage"] == 1.0
    assert "by_kind" in s


def test_compare_tree_mode_check(tmp_path):
    src = tmp_path / "s"
    src.mkdir()
    f = src / "x.sh"
    f.write_text("#!/bin/sh\n")
    f.chmod(0o755)
    man = build_manifest(str(src))
    # izni değiştir, sonra "geri yüklenmiş" ağacı taklit et
    f.chmod(0o644)
    matched, diffs = compare_tree(str(src), man, check_mode=True)
    assert diffs and any("izin" in d.detail for d in diffs)


def test_compare_tree_appledouble_ignored(tmp_path):
    src = make_tree(tmp_path / "s")
    man = build_manifest(str(src))
    (src / "._junk").write_bytes(b"x")
    matched, diffs = compare_tree(str(src), man)
    assert diffs == []


# ---- CLI -----------------------------------------------------------------
def test_cli_baseline_and_verify(tmp_path, capsys):
    src = make_tree(tmp_path / "s")
    mf = tmp_path / "m.json"
    from restoreproof.cli import main
    assert main(["baseline", str(src), "--out", str(mf)]) == 0
    assert mf.exists()
    arch = make_tar(src, tmp_path / "a.tar.gz")
    assert main(["verify", str(arch), "--manifest", str(mf),
                 "--no-color"]) == 0
    assert "KANITLANDI" in capsys.readouterr().out


def test_cli_verify_json(tmp_path, capsys):
    src = make_tree(tmp_path / "s")
    mf = tmp_path / "m.json"
    arch = make_tar(src, tmp_path / "a.tar.gz")
    from restoreproof.cli import main
    main(["baseline", str(src), "--out", str(mf)])
    capsys.readouterr()          # baseline çıktısını temizle
    assert main(["verify", str(arch), "--manifest", str(mf), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["status"] == STATUS_PROVEN


def test_cli_verify_fails_on_mismatch(tmp_path):
    src = make_tree(tmp_path / "s")
    mf = tmp_path / "m.json"
    from restoreproof.cli import main
    main(["baseline", str(src), "--out", str(mf)])
    other = tmp_path / "other"
    other.mkdir()
    (other / "farkli.txt").write_text("x")
    arch = make_tar(other, tmp_path / "a.tar.gz")
    assert main(["verify", str(arch), "--manifest", str(mf), "--no-color"]) == 1


def test_cli_verify_unsafe(tmp_path):
    arch = make_tar(tmp_path, tmp_path / "kotu.tar", members=[
        ("../kacak.txt", b"x"),
    ])
    from restoreproof.cli import main
    assert main(["verify", str(arch), "--no-color"]) == 2


def test_cli_verify_broken(tmp_path):
    p = tmp_path / "bozuk.tar.gz"
    p.write_bytes(b"\x1f\x8b\x08\x00kesik")
    from restoreproof.cli import main
    assert main(["verify", str(p), "--no-color"]) == 3


def test_cli_strict_requires_manifest(tmp_path):
    src = make_tree(tmp_path / "s")
    arch = make_tar(src, tmp_path / "a.tar.gz")
    from restoreproof.cli import main
    assert main(["verify", str(arch), "--strict", "--no-color"]) == 1


def test_cli_html(tmp_path):
    src = make_tree(tmp_path / "s")
    mf = tmp_path / "m.json"
    arch = make_tar(src, tmp_path / "a.tar.gz")
    out = tmp_path / "r.html"
    from restoreproof.cli import main
    main(["baseline", str(src), "--out", str(mf)])
    assert main(["verify", str(arch), "--manifest", str(mf),
                 "--html", str(out), "--no-color"]) == 0
    assert "KANITLANDI" in out.read_text()


def test_cli_baseline_empty(tmp_path):
    empty = tmp_path / "bos"
    empty.mkdir()
    from restoreproof.cli import main
    assert main(["baseline", str(empty), "--out", str(tmp_path / "m.json")]) == 2


def test_cli_cron(capsys):
    from restoreproof.cli import main
    assert main(["cron", "/backup/daily.tar.gz",
                 "--manifest", "/root/m.json"]) == 0
    out = capsys.readouterr().out
    assert "crontab" in out and "verify" in out


def test_cli_formats(capsys):
    from restoreproof.cli import main
    assert main(["formats"]) == 0
    assert "tar.gz" in capsys.readouterr().out
