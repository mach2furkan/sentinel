# Üçüncü Taraf Bileşenler ve Lisansları

Sentinel'in kendi kodu, belgeleri, simgesi ve görselleri [MIT lisansı](LICENSE) ile sunulur. Aşağıdaki bileşenler
kendi sahiplerine aittir ve kendi lisanslarıyla kullanılır; MIT lisansı onları kapsamaz.

## Depoda dağıtılanlar

`web/dist` içindeki derlenmiş panel bu paketlerin kodunu ve yazı tiplerini içerir. Lisans metinlerinin tamamı panelle
birlikte dağıtılır: [`web/public/licenses.txt`](web/public/licenses.txt), çalışan kurulumda `/licenses.txt`.

| Bileşen | Kullanım | Lisans |
| --- | --- | --- |
| react, react-dom, scheduler | Arayüz | MIT |
| react-router, react-router-dom, cookie, set-cookie-parser | Sayfa yönlendirme | MIT |
| @tanstack/react-query, @tanstack/query-core | Veri sorgulama | MIT |
| lucide-react | Simgeler | ISC |
| IBM Plex Sans, IBM Plex Mono (@fontsource) | Yazı tipleri | SIL Open Font License 1.1 |

Kural kataloğundaki teknik ve taktik adları MITRE ATT&CK® bilgi tabanındandır:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

ATT&CK, The MITRE Corporation'ın tescilli markasıdır; kullanım koşulları:
<https://attack.mitre.org/resources/legal-and-branding/terms-of-use/>. Proje MITRE tarafından desteklenmez.

Arama deneyinin verisi (`experiments/data/loghub`) LogHub derlemesinin OpenSSH, Linux ve Windows örneklerinden alınmıştır; yalnızca
ileti ve etiket sütunları tutulmuştur. Lisans metni aynı dizindedir, kaynağı <https://github.com/logpai/loghub>:

> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven
> Log Analytics. ISSRE, 2023.

## Kurulumda indirilenler

Bu bileşenler depoda bulunmaz; `pip install`, `npm ci` veya Docker onları kendi kaynaklarından indirir. Her paket kendi
lisans dosyasıyla gelir. Yalnızca doğrudan bağımlılıklar listelenmiştir.

| Bileşen | Kullanım | Lisans |
| --- | --- | --- |
| fastapi, pydantic, pydantic-settings, sqlalchemy, pyjwt | Sunucu | MIT |
| uvicorn, httpx | Sunucu | BSD-3-Clause |
| asyncpg, bcrypt, tzdata | Sunucu | Apache-2.0 |
| pixeltable-pgserver | Gömülü PostgreSQL (PostgreSQL lisanslı programları içerir) | Apache-2.0 |
| httpx, psutil | Ajan | BSD-3-Clause |
| pytest, pytest-cov | Testler | MIT |
| ruff, mypy | Kod denetimi | MIT |
| matplotlib | Deney grafikleri | Matplotlib lisansı (PSF tabanlı) |
| markdown | PDF rapor | BSD-3-Clause |
| vite, @vitejs/plugin-react, @types/* | Panel derlemesi | MIT |
| typescript | Panel derlemesi | Apache-2.0 |
| MathJax | PDF raporda formüller (CDN) | Apache-2.0 |
| Mermaid | PDF raporda çizimler (CDN) | MIT |

### Docker görüntüleri

| Görüntü | Lisans |
| --- | --- |
| postgres | PostgreSQL lisansı |
| elasticsearch, kibana | Elastic License 2.0 (kaynak kodu ayrıca SSPL ve AGPL-3.0 ile sunulur) |
| grafana | AGPL-3.0 |
| nginx | BSD-2-Clause |
| curlimages/curl | curl lisansı |
| python, node (derleme ve çalışma tabanı) | PSF, MIT |

Elastic ve Grafana bileşenleri değiştirilmeden, ayrı servisler olarak çalıştırılır; Sentinel onlarla yalnızca ağ üzerinden
konuşur ve onlar olmadan da çalışır. Depoda bu ürünlerin kodu yoktur.

## Biçimler ve standartlar

CycloneDX, STIX 2.1, iCalendar (RFC 5545), TOTP (RFC 6238) ve ATT&CK Navigator katman biçimi açık belirtimlerine göre
yeniden yazılmıştır; bu projelerden kod alınmamıştır. CIS Controls ve ISO/IEC 27001 maddeleri yalnızca numarasıyla anılır,
standart metinleri depoda yer almaz.

## Güncelleme

Panel bağımlılıkları değiştiğinde `python tools/build_licenses.py` çalıştırılır ve panel yeniden derlenir. Bir test,
derlemeye giren her paketin sürümüyle birlikte lisans dosyasında bulunduğunu denetler (`tests/test_licenses.py`).
