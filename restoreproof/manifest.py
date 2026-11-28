"""Manifesto: kaynak ağacın beklenen parmak izi.

Yedeği "kanıtlamak" için iki şey gerekir:
  1. yedeğin geri yüklenebilmesi (arşiv sağlamlığı)
  2. geri yüklenen içeriğin BEKLENENLE aynı olması (manifesto karşılaştırması)

Manifesto, yedek alınan kaynak dizinin SHA-256 parmak izlerini tutar.
Böylece "yedek aldım ama içi boş/eksik" durumu ortaya çıkar.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

MANIFEST_VERSION = 1
CHUNK = 1024 * 1024

#: Gerçek dünyada gürültü yapan, içerik taşımayan dosyalar.
#: macOS `tar` AppleDouble (._*) dosyaları ekler; Windows da Thumbs.db.
#: Bunlar yedeğin İÇERİĞİ sayılmaz, karşılaştırmada yok sayılır.
DEFAULT_IGNORE = [
    "._*",                    # macOS AppleDouble resource fork
    "*/._*",
    ".DS_Store", "*/.DS_Store",
    "__MACOSX/*", "*/*/__MACOSX/*",
    "Thumbs.db", "*/Thumbs.db",
    "desktop.ini", "*/desktop.ini",
    ".Spotlight-V100/*",
    ".fseventsd/*",
]


def hash_file(path: str, algorithm: str = "sha256") -> str:
    h = hashlib.new(algorithm)
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Entry:
    path: str
    sha256: str
    size: int
    mode: int = 0

    def to_dict(self) -> dict:
        return {"path": self.path, "sha256": self.sha256,
                "size": self.size, "mode": self.mode}

    @classmethod
    def from_dict(cls, d: dict) -> "Entry":
        return cls(path=d["path"], sha256=d["sha256"],
                   size=int(d.get("size", 0)), mode=int(d.get("mode", 0)))


@dataclass
class Manifest:
    root: str = ""
    created: str = ""
    entries: Dict[str, Entry] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(e.size for e in self.entries.values())

    def to_dict(self) -> dict:
        return {
            "version": MANIFEST_VERSION,
            "root": self.root,
            "created": self.created,
            "algorithm": "sha256",
            "file_count": len(self.entries),
            "total_bytes": self.total_bytes,
            "files": [e.to_dict() for e in
                      sorted(self.entries.values(), key=lambda x: x.path)],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Manifest":
        m = cls(root=d.get("root", ""), created=d.get("created", ""))
        for item in d.get("files", []):
            try:
                e = Entry.from_dict(item)
            except (KeyError, TypeError, ValueError):
                continue
            m.entries[e.path] = e
        return m

    def save(self, path: str) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=1),
                              encoding="utf-8")

    @classmethod
    def load(cls, path: str) -> "Manifest":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def walk_tree(root: str, *, exclude: Sequence[str] = (),
              ignore: Sequence[str] = None) -> List[Tuple[str, str]]:
    """(mutlak yol, göreli yol) çiftleri — sembolik bağlar atlanır."""
    import fnmatch

    ignore = DEFAULT_IGNORE if ignore is None else ignore
    root = os.path.abspath(root)
    if os.path.isfile(root):
        return [(root, os.path.basename(root))]
    out: List[Tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if exclude and any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p)
                               for p in exclude):
                continue
            if ignore and any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p)
                              for p in ignore):
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if os.path.islink(full):
                continue
            if not os.path.isfile(full):
                continue
            out.append((full, rel))
    return out


def build_manifest(root: str, *, exclude: Sequence[str] = (),
                   ignore: Sequence[str] = None) -> Manifest:
    """Kaynak ağaçtan manifesto üretir."""
    man = Manifest(
        root=os.path.abspath(root),
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    for full, rel in walk_tree(root, exclude=exclude, ignore=ignore):
        try:
            st = os.lstat(full)
            man.entries[rel] = Entry(
                path=rel, sha256=hash_file(full), size=st.st_size,
                mode=st.st_mode & 0o777,
            )
        except OSError:
            continue
    return man
