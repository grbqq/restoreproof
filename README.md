# restoreproof

**Yedeğinizin gerçekten geri yüklenebildiğini kanıtlar.**

Çoğu kurum yedeğinin *var olduğunu* bilir, *geri yüklenebildiğini* bilmez.
"Yedek alındı: başarılı" satırı bir kanıt değildir — ta ki ihtiyaç duyana kadar.

`restoreproof` üç soruyu cevaplar:

1. **Arşiv bütün mü?** (kesik/bozuk bayt)
2. **Güvenle açılıyor mu?** (path traversal / zip-slip engellenir)
3. **İçerik beklenenle aynı mı?** (SHA-256 manifest karşılaştırması)

Sıfır harici bağımlılık — yalnızca Python stdlib.

## Neden

Araştırmalar kurumların yedeklerine aşırı güvendiğini, geri yükleme testini
nadiren yaptığını gösteriyor. Yedek doğrulaması genellikle "arşiv bozuk mu?"
sorusunda kalır — oysa asıl felaket senaryosu **arşivin sağlam ama içeriğin
eksik** olmasıdır (yanlış dizin, yarım kalmış iş, sessizce atlanmış dosya).

## Kurulum

```bash
git clone https://github.com/grbqq/restoreproof.git
cd restoreproof
# bağımlılık yok
```

## Kullanım

```bash
# 1) Yedeğin alındığı kaynaktan beklenen içeriği kaydet
python -m restoreproof baseline /var/www --out www-manifest.json

# 2) Yedeği gerçekten geri yükle ve kanıtla
python -m restoreproof verify /backup/www-2026-11-29.tar.gz \
    --manifest www-manifest.json

# 3) JSON / HTML rapor
python -m restoreproof verify /backup/www.tar.gz \
    --manifest www-manifest.json --json
python -m restoreproof verify /backup/www.tar.gz \
    --manifest www-manifest.json --html rapor.html

# 4) cron satırı öner
python -m restoreproof cron /backup/daily.tar.gz --manifest /root/m.json
```

## Çıktı örneği — kanıtlandı

```
[KANITLANDI]  /backup/www-2026-11-29.tar.gz

  biçim        : tar.gz
  arşiv boyutu : 49.9 KB (14 üye)
  çıkarılan    : 11 dosya, 50.0 KB
  beklenen     : 4 dosya, 48.9 KB
  eşleşen      : 4 (%100.0)
  süre         : 0.01 sn
```

## Çıktı örneği — eksik yedek (gerçek tehlike)

```
[İÇERİK FARKLI]  /backup/eksik-yedek.tar.gz

  eşleşen      : 3 (%75.0)

  FARKLAR:
    [missing ] conf/app.conf
               geri yüklenen ağaçta yok (14 bayt bekleniyordu)
```

## Çıktı örneği — zip-slip saldırısı

```
[GÜVENSİZ ARŞİV]  /backup/kotu.tar

  REDDEDİLEN ÜYELER (hedef dışına yazma denemesi):
    ../kacak.txt
    ../../etc/kotu.conf
    /tmp/mutlak.txt

  HATA : 3 üye hedef dizin dışına yazmaya çalıştı (zip-slip). Çıkarma reddedildi.
```

## Çıkış kodları (cron/CI için)

| Kod | Durum | Anlam |
|---|---|---|
| `0` | `KANITLANDI` | geri yüklendi ve içerik aynı |
| `0` | `BÜTÜNLÜK OK` | arşiv sağlam ama manifesto verilmedi (içerik doğrulanmadı) |
| `1` | `İÇERİK FARKLI` | geri yüklendi ama eksik/fazla/değişmiş dosya var |
| `2` | `GÜVENSİZ` | path traversal denemesi — çıkarma reddedildi |
| `3` | `BOZUK` | arşiv açılamadı / kesik |

**Her hafta çalıştırın.** Çıkış kodu 0 değilse yedeğiniz yok demektir.

```bash
0 3 * * 0 root cd /opt/restoreproof && \
  python -m restoreproof verify /backup/daily.tar.gz \
    --manifest /root/manifest.json --json \
  > /var/log/restoreproof-$(date +\%F).json
```

## Güvenlik: zip-slip koruması

Yedekler **güvenilmeyen girdidir**. Kötü niyetli (veya ele geçirilmiş) bir
yedek arşivi `../../etc/cron.d/x` gibi üyelerle hedef dizin dışına yazabilir —
buna *zip-slip* / *tar traversal* denir.

`restoreproof` her üyeyi doğrular:

- Mutlak yollar (`/etc/x`) reddedilir
- `..` içeren yollar reddedilir
- Sembolik bağlar varsayılan olarak oluşturulmaz (bağ üzerinden dışarı yazma)
- Cihaz/özel dosyalar atlanır

Tespit edilirse **çıkarma reddedilir** ve çıkış kodu `2` olur.
`--allow-unsafe` ile zorlanabilir ama bu tehlikelidir ve gerekçesini
dokümante etmeniz gerekir.

## Gerçek dünya: macOS `tar` sorunu

macOS `tar` arşive `._*` (AppleDouble resource fork) dosyaları ekler. Bu
dosyalar içerik taşımaz, ama naif karşılaştırmalarda "fazladan dosya" gibi
görünüp yedeği hatalı biçimde başarısız gösterir.

`restoreproof` şunları **varsayılan olarak yok sayar**:

```
._*      .DS_Store      __MACOSX/*      Thumbs.db
desktop.ini      .Spotlight-V100/*      .fseventsd/*
```

Bu, araç geliştirilirken gerçek bir tatbikatta keşfedildi — teorik değil.

## Desteklenen biçimler

| Biçim | Durum |
|---|---|
| `.tar`, `.tar.gz`, `.tgz` | ✓ |
| `.tar.bz2`, `.tar.xz` | ✓ |
| `.zip` | ✓ |
| `.7z`, `.rar` | ✗ (açık hata — önce açın) |
| Şifreli zip | ✗ (açık hata) |

Biçim dosya imzasından tespit edilir, uzantıya güvenilmez.

## Diğer komutlar

```bash
python -m restoreproof formats     # desteklenen biçimler
python -m restoreproof --help
```

Faydalı bayraklar:

| Bayrak | Ne yapar |
|---|---|
| `--manifest` | beklenen içerik manifestosu |
| `--check-mode` | dosya izinlerini de karşılaştır |
| `--keep` | geçici geri yükleme dizinini silme (inceleme için) |
| `--strict` | manifesto yoksa hata kodu döndür |
| `--allow-unsafe` | path traversal bulunsa da devam et (TEHLİKELİ) |

## Nasıl çalışır

1. Arşiv **çıkarılmadan** listelenir, bütünlük test edilir
2. Üyeler doğrulanır (path traversal kontrolü)
3. Geçici bir dizine **gerçekten** çıkarılır
4. Her dosyanın SHA-256'sı manifestoyla karşılaştırılır
5. Geçici dizin silinir

Yani "acaba açılır mı" değil, **"açıldı, işte kanıtı"**.

## Test

```bash
python -m pytest tests/ -q      # 45 test
```

Testler gerçek arşivler üretir ve doğrular: tar.gz/zip/tar, bozuk (truncated)
arşiv, eksik/değişmiş/fazladan dosya, **path traversal saldırıları**,
AppleDouble yok sayma, izin karşılaştırması, tüm çıkış kodları.

## Sınırlar

- Arşivi **açmak** için disk alanı gerekir (yedeğin açılmış boyutu kadar)
- Şifreli arşivler desteklenmez (önce `gpg`/`openssl` ile açın)
- Veritabanı dökümlerinin **mantıksal** doğruluğunu denetlemez (dosya
  düzeyinde hash karşılaştırır) — DB restore testi ayrı bir iştir
- Artımlı (incremental) yedek zincirlerini tek tek ele almaz; tam/bağımsız
  arşivler için tasarlanmıştır
- `--allow-unsafe` kullanılırsa güvenlik garantisi kalkar

## İlgili

- [hashaudit](https://github.com/grbqq/hashaudit) — dosya bütünlüğü manifestosu
- [denetle](https://github.com/grbqq/denetle) — sunucu güvenlik denetimi

## Lisans

MIT
