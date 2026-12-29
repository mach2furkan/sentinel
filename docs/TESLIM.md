# Teslim Kılavuzu

## Teslim edilecekler

| İçerik | Yer |
| --- | --- |
| Teknik rapor | [`docs/RAPOR.pdf`](RAPOR.pdf), kaynağı [`docs/RAPOR.md`](RAPOR.md) |
| Kaynak kod | `server/`, `agent/`, `web/`, `run.py` |
| Testler | `server/tests/`, `agent/tests/`, `tests/`, `web/tests/` |
| Deneyler ve sonuçları | `experiments/`, `experiments/results/`, `docs/figures/` |
| Kurulum | [`README.md`](../README.md) |
| Kullanım kılavuzu | [`docs/KULLANIM_KILAVUZU.md`](KULLANIM_KILAVUZU.md) |
| Sunum | [`docs/SUNUM.pptx`](SUNUM.pptx); ad, numara ve ders ilk slayda elle yazılır |
| Tanıtım filmi | README'nin başındaki bağlantı (sürüm 1.5) |
| Geliştirme süreci | [`docs/GELISTIRME_SURECI.md`](GELISTIRME_SURECI.md) |
| Sürüm notları | [`CHANGELOG.md`](../CHANGELOG.md) |
| Lisans | [`LICENSE`](../LICENSE), [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) |

## Kapaklı rapor

Depo herkese açıktır; ad, numara ve okul bilgisi depoya yazılmaz, hocaya kapaklı raporla iletilir. Kapak sayfası olan PDF şu komutla üretilir (Chrome, internet bağlantısı ve
`pip install markdown` gerekir):

```bash
python tools/build_report_pdf.py --author "Ad Soyad" --number "Numara" --school "Okul" \
    --department "Bölüm" --course "Ders" --advisor "Danışman" --repo "https://github.com/mach2furkan/sentinel" --date "GG.AA.YYYY" --output Teslim-Raporu.pdf
```

`Teslim-*.pdf` dosyaları depoya eklenmez.

## Kaynak kodu tek dosya olarak verme

```bash
git archive --format=zip --prefix=sentinel/ -o ../sentinel.zip HEAD
```

Arşiv yalnızca depodaki dosyaları içerir; `.env` ve yerel veriler girmez.

## Depoyu herkese açmadan önce

Bir depo açıldığında yalnızca son hâli değil, bütün geçmişi, commit e-posta adresleri, sürüm ekleri ve Actions kayıtları da
görünür. Bu yüzden:

1. Geçmişte kişisel veri varsa depo o geçmişle açılmaz; dosyalar yeni bir depoya tek commit olarak konur.
2. Commit e-postası GitHub'ın `noreply` adresi olmalıdır (`git config user.email`).
3. `.env`, `.sentinel/` ve `Teslim-*.pdf` depoya eklenmez; `.gitignore` bunları dışarıda bırakır.

## Teslimden önce

1. `python run.py --check` ön koşulları denetler; `python tools/smoke_run.py` sistemi başlatıp panele girer ve kapatır.
2. `python -m pytest` tüm Python testlerini, `cd web && npm ci && npm test` panel testlerini çalıştırır.
3. `python run.py` ile panel açılır; giriş bilgileri komutun çıktısındadır.
4. Panelde **Kurulum Denetimi** sayfası eksik kalan ayarları gösterir.

## Sunum için kısa akış

1. **Genel Bakış:** ajanın gönderdiği canlı ölçümler.
2. **Varlıklar:** kritikliğin öncelik sırasını nasıl değiştirdiği, gruplar ve sessiz bilgisayarlar.
3. **Akıllı Arama:** "hatalı parola denemesi" sorgusunun İngilizce kayıtları bulması, benzer kayıtlar, Kalıplar sekmesinde nadir türler.
4. **Uyarılar:** Gruplu görünümde aynı nedenden gelen uyarılar; bir uyarının kanıtı, ATT&CK tekniği, müdahale kılavuzu ve önceki benzer uyarılar.
5. **Vakalar:** görevler, dosyanın özetini tarayıcıda hesaplayan delil kaydı, birleştirme, olay sonrası değerlendirme, Markdown belgesi.
6. **Yazılım Envanteri > Yazılım İlkesi:** kurulu bir programı yasaklayan kural eklenince uyarı hemen açılır, kural
   silinince kapanır.
7. **ATT&CK Matrisi:** kural kapsamı ve Navigator katmanı.
8. **Ayarlar > İşlem Kaydı:** mühür indirme, mühürle karşılaştırma.
9. **Ayarlar > Saklama ve Yedek:** hemen yedek alma ve yedeği denetleme.
10. **Kurulum Denetimi:** sistemin kendi kurulumunu nasıl puanladığı.
11. **Rapor, Bölüm 6:** deneylerin tasarımı nasıl değiştirdiği ve ölçülen sonuçlar.
12. **Rapor, Bölüm 7:** sistemin bilinen sınırları.
