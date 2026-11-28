"""Yedek arşivi açma — GÜVENLİ çıkarma.

Güvenlik notu: arşivler güvenilmeyen girdidir. Kötü niyetli bir arşiv
`../../etc/cron.d/x` gibi üyelerle hedef dizin dışına yazabilir
("zip-slip" / "tar traversal"). Bu modül HER üyeyi hedef dizinin içinde
kalacak biçimde doğrular; dışarı çıkan üye varsa çıkarmayı REDDEDER.

Desteklenen: .tar, .tar.gz/.tgz, .tar.bz2, .tar.xz, .zip
Desteklenmeyen (açık hata): .7z, .rar, şifreli zip
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import stat as statmod
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple


class ArchiveError(Exception):
    """Arşiv açılamadı / güvensiz."""


class UnsafeArchive(ArchiveError):
    """Path traversal denemesi tespit edildi."""


@dataclass
class Member:
    """Arşivdeki tek giriş."""

    name: str
    size: int = 0
    is_dir: bool = False
    is_link: bool = False
    link_target: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "size": self.size, "dir": self.is_dir,
                "link": self.is_link, "link_target": self.link_target}


@dataclass
class ListResult:
    members: List[Member] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def files(self) -> List[Member]:
        return [m for m in self.members if not m.is_dir]

    @property
    def total_bytes(self) -> int:
        return sum(m.size for m in self.members if not m.is_dir)


# ---------------------------------------------------------------------------
# biçim tespiti
# ---------------------------------------------------------------------------
MAGIC = [
    (b"\x1f\x8b", "tar.gz"),
    (b"BZh", "tar.bz2"),
    (b"\xfd7zXZ\x00", "tar.xz"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),      # boş zip
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
]


def detect_format(path: str) -> str:
    """Dosya imzasından arşiv biçimini tespit eder."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
    except OSError as exc:
        raise ArchiveError(f"okunamadı: {exc}")
    for magic, name in MAGIC:
        if head.startswith(magic):
            if name in ("7z", "rar"):
                raise ArchiveError(
                    f"{name} biçimi desteklenmiyor (stdlib ile açılamaz). "
                    f"Önce açın: 7z x / unrar x")
            return name
    # tar'ın sihirli baytı 257. offsette
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    raise ArchiveError("tanınmayan arşiv biçimi (desteklenen: tar, tar.gz, "
                       "tar.bz2, tar.xz, zip)")


def _is_root_entry(name: str) -> bool:
    """Arşivin kökünü temsil eden zararsız girdiler ('.', './')."""
    return name in ("", ".", "./", "/")


def _safe_join(base: str, name: str) -> str:
    """Üye adını hedef dizin içinde güvenli bir yola çözer.

    Zip-slip / tar traversal denemelerini reddeder.
    """
    if not name:
        raise UnsafeArchive("boş üye adı")
    if name in (".", "./"):
        # `tar czf x .` gibi arşivlerde kök dizin girdisi normaldir
        return os.path.abspath(base)
    # mutlak yol ve sürücü harfi reddedilir
    if os.path.isabs(name) or (len(name) > 1 and name[1] == ":"):
        raise UnsafeArchive(f"mutlak yol reddedildi: {name}")
    # normalize: .., sembolik bağ, boşluk
    norm = os.path.normpath(name).replace("\\", "/")
    if norm == ".." or norm.startswith("../") or "/../" in norm:
        raise UnsafeArchive(f"dizin dışına çıkış reddedildi: {name}")
    target = os.path.abspath(os.path.join(base, norm))
    base_abs = os.path.abspath(base)
    if target != base_abs and not target.startswith(base_abs + os.sep):
        raise UnsafeArchive(f"hedef dizin dışında: {name}")
    return target


# ---------------------------------------------------------------------------
# listeleme
# ---------------------------------------------------------------------------
def list_archive(path: str) -> ListResult:
    """Arşiv içeriğini çıkarmadan listeler (bütünlük kontrolü yapar)."""
    fmt = detect_format(path)
    out = ListResult()
    if fmt == "zip":
        try:
            with zipfile.ZipFile(path) as zf:
                bad = zf.testzip()
                if bad is not None:
                    out.warnings.append(f"bozuk üye: {bad}")
                for info in zf.infolist():
                    out.members.append(Member(
                        name=info.filename,
                        size=info.file_size,
                        is_dir=info.is_dir(),
                        is_link=(info.external_attr >> 16) & 0o170000 == 0o120000,
                    ))
        except zipfile.BadZipFile as exc:
            raise ArchiveError(f"bozuk zip: {exc}")
        return out

    try:
        with tarfile.open(path, "r:*") as tf:
            for m in tf.getmembers():
                out.members.append(Member(
                    name=m.name, size=m.size, is_dir=m.isdir(),
                    is_link=m.issym() or m.islnk(),
                    link_target=m.linkname or "",
                ))
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        # kesilmiş gzip/bz2/xz akışları EOFError/OSError verebilir
        raise ArchiveError(f"bozuk/eksik tar arşivi: {exc}")
    except Exception as exc:  # beklenmedik bozulma
        raise ArchiveError(f"arşiv okunamadı: {exc}")
    return out


# ---------------------------------------------------------------------------
# güvenli çıkarma
# ---------------------------------------------------------------------------
@dataclass
class ExtractResult:
    dest: str = ""
    files: int = 0
    bytes_written: int = 0
    skipped: List[str] = field(default_factory=list)
    rejected: List[str] = field(default_factory=list)
    warnings_msg: str = ""

    @property
    def safe(self) -> bool:
        return not self.rejected


def extract_safe(path: str, dest: str, *, reject_links: bool = True) -> ExtractResult:
    """Arşivi hedef dizine GÜVENLİ biçimde çıkarır.

    Dizin dışına yazmaya çalışan üyeler çıkarılmaz ve `rejected` listesine
    yazılır. `reject_links=True` ise sembolik bağlar hiç oluşturulmaz
    (bağ üzerinden dışarı yazma saldırısını engeller).
    """
    fmt = detect_format(path)
    os.makedirs(dest, exist_ok=True)
    res = ExtractResult(dest=dest)
    dest_abs = os.path.abspath(dest)

    if fmt == "zip":
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if _is_root_entry(info.filename):
                    continue
                try:
                    target = _safe_join(dest_abs, info.filename)
                except UnsafeArchive:
                    res.rejected.append(info.filename)
                    continue
                if info.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                # sembolik bağ: zip'te external_attr ile gelir
                is_link = (info.external_attr >> 16) & 0o170000 == 0o120000
                if is_link and reject_links:
                    res.skipped.append(info.filename)
                    continue
                os.makedirs(os.path.dirname(target) or dest_abs, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
                        res.bytes_written += len(chunk)
                res.files += 1
        return res

    try:
      with tarfile.open(path, "r:*") as tf:
        for member in tf.getmembers():
            if _is_root_entry(member.name):
                continue
            try:
                target = _safe_join(dest_abs, member.name)
            except UnsafeArchive:
                res.rejected.append(member.name)
                continue
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            if (member.issym() or member.islnk() or member.isdev()):
                if reject_links:
                    res.skipped.append(member.name)
                    continue
            if not member.isfile():
                res.skipped.append(member.name)
                continue
            # dosyayı akıt (bellek şişmesin)
            src = tf.extractfile(member)
            if src is None:
                res.skipped.append(member.name)
                continue
            os.makedirs(os.path.dirname(target) or dest_abs, exist_ok=True)
            with src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    res.bytes_written += len(chunk)
            # izinleri koru (maskelenmiş)
            try:
                os.chmod(target, member.mode & 0o777)
            except OSError:
                pass
            res.files += 1
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        if res.files == 0:
            raise ArchiveError(f"bozuk/eksik tar arşivi: {exc}")
        res.warnings_msg = str(exc)   # kısmen çıkarıldı
    except Exception as exc:
        raise ArchiveError(f"arşiv çıkarılamadı: {exc}")
    return res
