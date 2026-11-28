"""restoreproof — yedeğin gerçekten geri yüklenebildiğini KANITLAR.

Sorun: çoğu kurum yedeğinin var olduğunu sanır, geri yüklenebildiğini
bilmez. "Yedek alındı" raporu, "yedek geri yüklendi" kanıtı değildir.

restoreproof üç soruyu cevaplar:
  1. ARŞİV BÜTÜN MÜ?      (bozuk bayt, eksik parça)
  2. GÜVENLE AÇILIYOR MU? (path traversal / zip-slip engellenir)
  3. İÇERİK AYNI MI?      (hash bazlı manifest karşılaştırması)

Sıfır harici bağımlılık (stdlib: tarfile, zipfile, hashlib).
"""

__version__ = "0.1.0"
