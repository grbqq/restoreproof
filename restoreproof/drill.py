"""Tatbikat: yedeği gerçekten geri yükle ve kanıtla.

Akış:
  1. arşiv bütünlüğü (listeleme/test)
  2. güvenli çıkarma (path traversal engellenir)
  3. manifesto ile içerik karşılaştırması
  4. sonuç: PROVEN / CONTENT_MISMATCH / UNSAFE / BROKEN

Sonuç kodları cron/CI için anlamlıdır.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Sequence

from .archive import ArchiveError, ExtractResult, UnsafeArchive, extract_safe, list_archive
from .manifest import Entry, Manifest, hash_file

#: sonuç durumları
STATUS_PROVEN = "proven"           # yedek geri yüklendi ve içerik aynı
STATUS_MISMATCH = "mismatch"       # geri yüklendi ama içerik farklı
STATUS_UNSAFE = "unsafe"           # arşiv hedef dışına yazmaya çalıştı
STATUS_BROKEN = "broken"           # arşiv bozuk/açılamadı
STATUS_NO_MANIFEST = "no_manifest" # manifesto yok: yalnızca bütünlük doğrulandı

STATUS_RANK = {STATUS_PROVEN: 0, STATUS_NO_MANIFEST: 1,
               STATUS_MISMATCH: 2, STATUS_UNSAFE: 3, STATUS_BROKEN: 4}


@dataclass
class Difference:
    kind: str            # missing / extra / modified
    path: str
    detail: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "path": self.path, "detail": self.detail}


@dataclass
class Drill:
    """Bir geri yükleme tatbikatının sonucu."""

    archive: str = ""
    status: str = STATUS_BROKEN
    duration_s: float = 0.0
    archive_format: str = ""
    members: int = 0
    archive_bytes: int = 0
    extracted_files: int = 0
    extracted_bytes: int = 0
    expected_files: int = 0
    expected_bytes: int = 0
    matched: int = 0
    differences: List[Difference] = field(default_factory=list)
    rejected: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def proven(self) -> bool:
        return self.status in (STATUS_PROVEN, STATUS_NO_MANIFEST)

    @property
    def coverage(self) -> float:
        """Beklenen dosyaların kaçı doğru geri yüklendi (0-1)."""
        if self.expected_files == 0:
            return 1.0 if self.extracted_files > 0 else 0.0
        return round(self.matched / self.expected_files, 4)

    @property
    def summary(self) -> dict:
        by_kind: Dict[str, int] = {}
        for d in self.differences:
            by_kind[d.kind] = by_kind.get(d.kind, 0) + 1
        return {
            "archive": self.archive,
            "status": self.status,
            "proven": self.proven,
            "format": self.archive_format,
            "duration_s": round(self.duration_s, 2),
            "members": self.members,
            "archive_bytes": self.archive_bytes,
            "expected_files": self.expected_files,
            "extracted_files": self.extracted_files,
            "matched": self.matched,
            "coverage": self.coverage,
            "differences": len(self.differences),
            "by_kind": by_kind,
            "rejected": len(self.rejected),
            "errors": len(self.errors),
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary,
            "differences": [d.to_dict() for d in self.differences[:500]],
            "rejected": self.rejected[:200],
            "warnings": self.warnings[:50],
            "errors": self.errors[:50],
        }


def compare_tree(restored_root: str, manifest: Manifest, *,
                 check_mode: bool = False,
                 max_diffs: int = 10_000,
                 ignore: Optional[Sequence[str]] = None) -> tuple:
    """Geri yüklenen ağaç ile manifestoyu karşılaştırır."""
    import fnmatch
    from .manifest import DEFAULT_IGNORE
    ignore = DEFAULT_IGNORE if ignore is None else ignore
    diffs: List[Difference] = []
    matched = 0
    restored: Dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(restored_root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, restored_root).replace(os.sep, "/")
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            restored[rel] = full

    for rel, entry in sorted(manifest.entries.items()):
        full = restored.get(rel)
        if full is None:
            diffs.append(Difference("missing", rel,
                                    f"geri yüklenen ağaçta yok ({entry.size} bayt bekleniyordu)"))
            if len(diffs) >= max_diffs:
                break
            continue
        try:
            sha = hash_file(full)
            size = os.path.getsize(full)
        except OSError as exc:
            diffs.append(Difference("modified", rel, f"okunamadı: {exc}"))
            continue
        if sha != entry.sha256:
            diffs.append(Difference(
                "modified", rel,
                f"içerik farklı ({entry.size} → {size} bayt)"))
        elif check_mode and entry.mode and (os.stat(full).st_mode & 0o777) != entry.mode:
            diffs.append(Difference(
                "modified", rel,
                f"izin farklı ({entry.mode:04o} → "
                f"{os.stat(full).st_mode & 0o777:04o})"))
        else:
            matched += 1
        if len(diffs) >= max_diffs:
            break

    for rel in sorted(set(restored) - set(manifest.entries)):
        if any(fnmatch.fnmatch(rel, p) for p in ignore):
            continue
        diffs.append(Difference("extra", rel, "manifestoda yok (fazladan dosya)"))
        if len(diffs) >= max_diffs:
            break

    return matched, diffs


def run_drill(archive: str, *, manifest: Optional[Manifest] = None,
              workdir: Optional[str] = None, keep: bool = False,
              check_mode: bool = False,
              allow_unsafe: bool = False) -> Drill:
    """Tam geri yükleme tatbikatı çalıştırır."""
    t0 = time.time()
    drill = Drill(archive=os.path.abspath(archive))

    if not os.path.exists(archive):
        drill.status = STATUS_BROKEN
        drill.errors.append(f"arşiv yok: {archive}")
        drill.duration_s = time.time() - t0
        return drill

    drill.archive_bytes = os.path.getsize(archive)

    # 1) bütünlük
    try:
        listing = list_archive(archive)
        drill.members = len(listing.members)
        drill.warnings.extend(listing.warnings)
        drill.archive_format = _fmt(archive)
    except ArchiveError as exc:
        drill.status = STATUS_BROKEN
        drill.errors.append(str(exc))
        drill.duration_s = time.time() - t0
        return drill

    # 2) güvenli çıkarma
    tmp = None
    dest = workdir
    try:
        if dest is None:
            tmp = tempfile.mkdtemp(prefix="restoreproof-")
            dest = tmp
        try:
            ex: ExtractResult = extract_safe(archive, dest)
        except UnsafeArchive as exc:
            drill.status = STATUS_UNSAFE
            drill.errors.append(str(exc))
            return drill
        except ArchiveError as exc:
            drill.status = STATUS_BROKEN
            drill.errors.append(str(exc))
            return drill

        drill.extracted_files = ex.files
        drill.extracted_bytes = ex.bytes_written
        drill.skipped = ex.skipped
        drill.rejected = ex.rejected

        if ex.rejected and not allow_unsafe:
            drill.status = STATUS_UNSAFE
            drill.errors.append(
                f"{len(ex.rejected)} üye hedef dizin dışına yazmaya çalıştı "
                f"(zip-slip). Çıkarma reddedildi.")
            return drill

        # 3) içerik karşılaştırması
        if manifest is None:
            drill.status = STATUS_NO_MANIFEST
            drill.warnings.append(
                "manifesto verilmedi — yalnızca arşiv bütünlüğü ve güvenli "
                "çıkarma doğrulandı; İÇERİK doğrulanmadı. "
                "Gerçek kanıt için: restoreproof baseline <kaynak>")
            return drill

        drill.expected_files = len(manifest.entries)
        drill.expected_bytes = manifest.total_bytes
        matched, diffs = compare_tree(dest, manifest, check_mode=check_mode)
        drill.matched = matched
        drill.differences = diffs
        drill.status = STATUS_PROVEN if not diffs else STATUS_MISMATCH
        return drill
    finally:
        if tmp is not None and not keep:
            shutil.rmtree(tmp, ignore_errors=True)
        elif tmp is not None and keep:
            drill.warnings.append(f"geri yükleme dizini korundu: {tmp}")
        drill.duration_s = time.time() - t0


def _fmt(path: str) -> str:
    from .archive import detect_format
    try:
        return detect_format(path)
    except ArchiveError:
        return "?"


def exit_code(drill: Drill) -> int:
    """CI/cron için çıkış kodu."""
    return {
        STATUS_PROVEN: 0,
        STATUS_NO_MANIFEST: 0,     # bütünlük doğrulandı ama içerik değil
        STATUS_MISMATCH: 1,
        STATUS_UNSAFE: 2,
        STATUS_BROKEN: 3,
    }.get(drill.status, 3)
