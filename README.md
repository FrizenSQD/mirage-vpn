# MIRAGE v2 — Hardened Post-Quantum, Sub-16KB Morphing Anti-TSPU VPN Protocol

**MIRAGE** (*Morphing, Interleaved, Resilient Anti-DPI Gateway Engine*) — экспериментальный анти-DPI VPN-протокол и эталонная реализация на Go 1.24+ (стандартная криптобиблиотека Go `crypto/mlkem` + `github.com/refraction-networking/utls` для браузерных TLS-отпечатков), синтезирующий практики всех поколений VPN, архитектуру **Zapret 2.0 (`bol-van/zapret2`)** и адаптивный механизм **Sub-Threshold Session Splicing (STSS)** против современных блокировок ТСПУ.

---

## Архитектурные столпы (MIRAGE v2 Hardened)

1. **Несвязываемость запросов и QUIC-style Header Protection (`pkg/crypto`, `pkg/entropy`):**
   * **`SessionID` никогда не передается в теле wire-пакета открытым текстом** — он привязан только внутри неявного AAD `AES-256-GCM`.
   * Заголовок пакета (`Epoch | Seq | Flags`) защищен одноразовой маской `SHAKE256("mirage-v2-hp|" || HeaderKey || HeaderSalt_12B)` на каждый пакет.
   * В `pkg/entropy` на каждый вызов `Encode` генерируется свежий **8-байтный CSPRNG IV** и накладывается ключевой поток `SHAKE256(K_entropy || IV)` до отображения на алфавит — два кодирования даже идентичных данных не совпадают с первого байта (**максимальный общий префикс по 200 POST-телам одной сессии = 1 байт, 0 коррелированных пар**).
   * В `udp-cps` маршрутизация идет через одноразовый `RouteSalt(12B) || (SessionID XOR mask)` — ни одного повторяющегося байта между UDP-пакетами одной сессии.

2. **Гибридная постквантовая криптография + Perfect Forward Secrecy:**
   * 1-RTT хендшейк **X25519 + ML-KEM-768 (NIST FIPS 203)** + PSK + **HKDF-SHA3-256** + **AES-256-GCM** + эпохальная ротация ключей + 512-битное окно anti-replay + QUIC-подобная ретрансмиссия со свежим `Seq`/`Nonce`.

3. **Аутентичный браузерный TLS (`uTLS`) и строгая политика сертификатов (`pkg/carrier/tls_mimic.go`):**
   * Клиент использует **`github.com/refraction-networking/utls v1.8.2`** (`chrome`, `firefox`, `ios`, `safari`, `randomized`) — формирует подлинный браузерный `ClientHello` (с RFC 8701 GREASE и браузерными расширениями, а не отпечаток Go `crypto/tls`).
   * Сервер **отказывается запускаться с самоподписанным сертификатом по умолчанию** (`allow_self_signed: false`) — для продакшна требуется валидный сертификат CA (Let's Encrypt / ACME) либо развертывание за реальным Nginx/Caddy.

4. **Адаптивный Keep-Alive + Sub-16KB Evader + Ноль Idle-спама (`pkg/carrier/sub16k_http.go`):**
   * **Zero Idle Spam:** при отсутствии активных потоков воркеры спят на event-driven канале `WaitActivity` (**0 новых TCP-соединений в простое**, без фонового биконинга). При тихом открытом потоке применяется экспоненциальный backoff с джиттером + серверный long-poll.
   * **Адаптивный транспорт под WAN RTT (40–100 мс):** по умолчанию (`evade_16kb: false`) используется **HTTP/1.1 Keep-Alive** (минимум TCP/TLS рукопожатий, высокая скорость на реальных каналах Россия ↔ Европа). При обнаружении 16 КБ blackhole через типизированную ошибку `ErrKindTimeout` (`desync.ClassifyNetError`) клиент **автоматически переключается в строгий Sub-16KB Evader режим** (< 13.5 КБ на сокет + пул параллельных воркеров) без разрыва пользовательских соединений.

5. **RFC/nginx-корректный `SilentMirror`, серверная безопасность и Zapret 2.0:**
   * **SilentMirror** при заданном `decoy_addr` прозрачно зеркалирует сырой TCP на настоящий локальный `nginx`/`caddy`; во встроенном режиме строго соблюдает статусы nginx: **`400 Bad Request`** на бинарный мусор, **`404 Not Found`** на неизвестные пути, **`405 Not Allowed`** на неавторизованные/поддельные/повторные `POST` (нулевой оракул), **`200 OK`** только на `GET /`.
   * **Серверный SSRF-фильтр** (`pkg/proxy/dial_policy.go`, включен по умолчанию): резолвит DNS до подключения (защита от DNS rebinding) и блокирует `127.0.0.0/8`, `::1`, `169.254.0.0/16` (cloud metadata), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), multicast и unspecified.
   * **Управление памятью (`SessionStore` GC):** TTL-очистка неактивных сессий (`session_idle_timeout_sec`), жесткий лимит `max_sessions` с LRU-вытеснением и мгновенное удаление по `FrameSessionClose`.
   * **Кооперативный модуль Zapret 2.0:** [zapret2/mirage-desync.lua](zapret2/mirage-desync.lua) + конфиги для `nfqws2` (Linux) и `winws2` (Windows).

---

## Результаты локального регрессионного аудит-стенда (`go test -v -race ./...`)

> **Честная оговорка:** встроенный симулятор (`pkg/simulator`) — это **локальный состязательный регрессионный стенд** для воспроизводимой проверки конкретных свойств протокола (полнопоточная энтропия, несвязываемость тел, nginx-parity active probing, 16 КБ blackhole, idle beaconing, WAN RTT 60 мс, SSRF, GC). Он **не заменяет полевые испытания на реальных операторах связи РФ**.

| Проверка локального аудит-стенда | Результат | Фактические замеры (`-race`) |
| :--- | :---: | :--- |
| Baseline: длинный TCP-поток (1 сокет) против 16 КБ лимита | **BLOCKED** | Молчаливый blackhole после 16 384 Б |
| Baseline: HTTP POST + сырой шифротекст в теле (256 Б окно) | **BLOCKED** | Сброшен полнопоточным энтропийным DPI |
| **MIRAGE v2 — Аудит простоя (1.2s idle)** | **PASS** | **0 новых TCP-соединений** за время простоя |
| **MIRAGE v2 — Полнопоточный 16 КБ + 256 Б энтропийный DPI** | **PASS** | 256 КБ туда/обратно, **макс. 11 156 Б/сокет (< 16 384 Б)**, 0 срабатываний |
| **MIRAGE v2 — Кросс-запросная корреляция 200 POST-тел** | **PASS** | `maxCommonPrefix = 1 Б`, `linkedPairs(>=8B) = 0`, `worst256B_H = 5.99`, `100% ASCII` |
| **MIRAGE v2 — Строгий Nginx-Parity Active Probing + Replay** | **PASS** | `GET /`=200, `GET /404`=404, `POST`=405==`Forged`=405, `Garbage`=**`400 Bad Request`**, `RealReplay`=405 |
| **MIRAGE v2 — Браузерный uTLS Chrome (`HelloChrome_Auto`)** | **PASS** | Перехвачен `ClientHello` **1762 Б с RFC 8701 GREASE** |
| **MIRAGE v2 — Симуляция WAN RTT 60 мс (РФ ↔ Европа) + 16 КБ** | **PASS** | 64 КБ за 869 мс (~73.6 КБ/с на 6 воркерах, `max/sock=9722 Б`) |
| **MIRAGE v2 — WAN Keep-Alive (`evade_16kb=false`)** | **PASS** | 64 КБ через единицы переиспользуемых TCP-сокетов (vs ~159 в Sub-16KB) |
| **MIRAGE v2 — UDP Blackhole -> `AutoCircular` эвакуация** | **PASS** | Автопереход на TCP Sub-16KB при 100% потере UDP |
| **Серверная безопасность (SSRF, Self-Signed TLS, Session GC)** | **PASS** | Заблокированы `127.0.0.1`/`::1`/`169.254.169.254`/`10.0.0.1`; запрет тихого self-signed; GC освободил 100% протухших сессий |

---

## Быстрый старт

### Сборка и запуск полного аудит-набора
```bash
# Полный прогон всех тестов, uTLS, SSRF, GC и аудит-стенда ТСПУ с детектором гонок
go test -v -race ./...

# Сборка бинарника
go build -o mirage ./cmd/mirage

# Запуск локального аудит-стенда (с опциональной симуляцией WAN RTT 60 мс)
./mirage tspu-test -kb 128 -rtt-ms 60

# Полнопоточный анализ энтропии (глобальная H + макс. скользящее окно 256 Б)
./mirage analyze -size 4096
```

### Генерация постквантовых ключей и запуск (рекомендуемый режим: `tls-mimic` + `uTLS chrome`)
```bash
# 1. Сгенерировать пару ключей (PSK + X25519 + ML-KEM-768) и шаблоны конфигов
./mirage keygen -out-server server.local.json -out-client client.local.json \
  -server-addr your-domain.example:443 -decoy-host your-domain.example

# 2. Укажите пути к реальному Let's Encrypt сертификату и decoy_addr (локальный nginx) в server.local.json
./mirage server -c server.local.json

# 3. Запустите клиент (локальный SOCKS5 + HTTP CONNECT прокси на 127.0.0.1:1080)
./mirage client -c client.local.json
```

---

## Документация

* [docs/01-vpn-protocols-survey.md](docs/01-vpn-protocols-survey.md) — обзор всех поколений VPN (Legacy → 2026)
* [docs/02-zapret2-and-dpi-analysis.md](docs/02-zapret2-and-dpi-analysis.md) — архитектура Zapret 2.0 (`bol-van/zapret2`)
* [docs/03-tspu-threat-model.md](docs/03-tspu-threat-model.md) — модель угроз ТСПУ (8 векторов и контрмеры)
* [docs/04-mirage-protocol-spec.md](docs/04-mirage-protocol-spec.md) — формальная спецификация MIRAGE v2 (Header Protection, PQ, IV-Entropy, STSS)
* [zapret2/mirage-desync.lua](zapret2/mirage-desync.lua) — кооперативный Lua-модуль для `nfqws2` / `winws2`

## Ограничения и честный статус
* **L3 Белые списки (CIDR/ASN drop-all):** ни один протокол не обойдет прямой L3-сброс зарубежного IP — требуется каскадирование через разрешенный релей/CDN (поддерживается асимметричный режим `split-asym`).
* **Полевые испытания:** проект является открытой исследовательской реализацией; перед использованием в критических средах необходим независимый криптографический аудит и полевое тестирование на целевых провайдерах.

## Лицензия
MIT License — см. [LICENSE](LICENSE).
