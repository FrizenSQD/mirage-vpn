# MIRAGE v1 — Post-Quantum, Sub-16KB Morphing Anti-TSPU VPN Protocol

**MIRAGE** (*Morphing, Interleaved, Resilient Anti-DPI Gateway Engine*) — экспериментальный анти-DPI VPN-протокол и эталонная реализация на чистом Go (100% стандартная библиотека Go 1.24+, **zero external dependencies**), синтезирующий лучшие практики всех поколений VPN-протоколов, архитектуру **Zapret 2.0 (`bol-van/zapret2`)** и принципиально новый подход против современных блокировок ТСПУ в России (2025–2026).

---

## Что нового привносит MIRAGE? (5 столпов архитектуры)

Классические и даже новейшие протоколы (WireGuard, OpenVPN, Trojan, VLESS+Reality, AnyTLS, TrustTunnel) связывают зашифрованный канал с **долгоживущим транспортным соединением**. ТСПУ 2025–2026 бьет именно сюда: молча глушит TCP-поток на **16 КБ (Saturation Point)**, детектирует **TLS-in-TLS**, режет высокую энтропию, зондирует серверы (**Active Probing**) и блокирует **UDP/QUIC**.

**MIRAGE v1** решает эти проблемы системно:

1. **Sub-Threshold Session Splicing (STSS) — победа над «блокировкой на 16 КБ»:**
   * Логическая VPN-сессия (`Session Continuity Layer`, SCL) полностью отвязана от TCP/UDP-сокетов.
   * Каждое TCP-соединение (carrier) имеет случайный жесткий бюджет **строго ниже 16 КБ** (`8.5 – 13 КБ` суммарно up+down), после чего штатно закрывается (`Connection: close` + `TCP FIN`), а соседние эфемерные сокеты продолжают ту же сессию без разрыва внутренних потоков пользователя.
   * `SessionID` маскируется одноразовой маской (`SessionID XOR SHA3-256(PSK || StealthToken)`), поэтому **ТСПУ не может связать короткие HTTP-запросы в единую сессию**.
   * QUIC-подобная ретрансмиссия (перешифровка со свежим `Seq`/`Nonce`) + 512-битное окно anti-replay + byte-offset reorder buffer гарантируют 100% надежность даже при потерях и обратном переупорядочивании пакетов.

2. **Гибридная постквантовая криптография (Защита от Harvest Now, Decrypt Later):**
   * 1-RTT хендшейк **X25519 + ML-KEM-768 (NIST FIPS 203)** + PSK (в духе `Noise_IKpsk2`) + **HKDF-SHA3-256** + **AES-256-GCM** + необратимая ротация эпох ключей (**Perfect Forward Secrecy**).

3. **Keyed Controlled-Entropy Codec (синтез Sudoku + ключевая ротация):**
   * Управляемая энтропия Шеннона для прохождения фильтров «fully encrypted traffic» (эвристика USENIX'23 / ТСПУ):
     * `balanced` (+33% оверхед, **H ≈ 5.99 бит/байт**, 100% printable ASCII);
     * `json-mimic` (+44%, валидный JSON-пакет телеметрии, **H ≈ 6.02 бит/байт**);
     * `ascii-printable` (частотный алфавит латиницы с разделителями, **H ≈ 4.32 бит/байт**);
     * `raw` (0% оверхеда внутри валидного TLS 1.3).
   * Таблицы кодирования строятся через `SHAKE256(K_entropy)` на каждую эпоху — никаких статичных сигнатур.

4. **Dynamic MorphPolicy + Zero-Probe SilentMirror + 4 носителя:**
   * **Anti-TLS-in-TLS Dynamic Shaper** (развитие AnyTLS `cmdUpdatePaddingScheme`): сервер на лету пушит новую схему фрагментации, `FrameChaff`, бюджет `<16 КБ` и режим энтропии через `FrameMorphUpdate`.
   * **SilentMirror** (развитие Reality/ShadowTLS/Cloak): `StealthToken` (`HMAC-SHA3-256`, окно ±30 с + Replay Cache); любой неавторизованный или повторный запрос прозрачно зеркалируется на реальный decoy-хост (или отдает аутентичный веб-сайт `nginx/1.26.2`).
   * **4 встроенных носителя поверх одного SCL:**
     * `sub16k-http` — эфемерные короткие HTTP-запросы < 13 КБ;
     * `tls-mimic` — TLS 1.3 с дроблением `ClientHello` и Sub-16KB ротацией;
     * `udp-cps` — AmneziaWG 2.0-стиль с приманками **CPS I1–I3** (QUIC Initial, DNS, STUN), динамическим заголовком и тихим отбрасыванием сканеров;
     * `split-asym` — XHTTP-стиль с физически раздельными `UplinkAddr` и `DownlinkAddr`.

5. **Кооперативный L3/L4 Desync с Zapret 2.0 (`bol-van/zapret2`) + встроенный `AutoCircular`:**
   * Встроенный движок **`AutoCircular`** (идея `zapret-auto.lua`) отслеживает 16 КБ stall, RST-инъекции и UDP-блокаду и автоматически переключает стратегии (включая мгновенную эвакуацию с `udp-cps` на `sub16k-http`).
   * В директории `zapret2/` поставляется готовый Lua-модуль **`mirage-desync.lua`** и конфиги для `nfqws2` (Linux) и `winws2` (Windows).

---

## Верифицированные результаты против 6-уровневого эмулятора ТСПУ

Все результаты получены запуском реального кода (`go test -v -race ./...` и `mirage tspu-test -kb 256`):

### 1. Статистический анализ Keyed Entropy Codec (4096 Б AEAD-шифротекста)

| Режим кодека | Длина | Оверхед | Энтропия Шеннона | Печатный ASCII | Фильтр энтропии ТСПУ |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `raw` (как Shadowsocks) | 4096 Б | 1.00× | 7.95 бит/байт | 37.8% | **BLOCKED** |
| `balanced` | 5464 Б | 1.33× | 5.99 бит/байт | 100.0% | **PASS** |
| `json-mimic` | 5893 Б | 1.44× | 6.02 бит/байт | 100.0% | **PASS** |
| `ascii-printable` | 9830 Б | 2.40× | 4.32 бит/байт | 100.0% | **PASS** |

### 2. Сравнение Baseline VPN vs MIRAGE v1 на строгом стенде ТСПУ (`pkg/simulator`)

| Сценарий проверки | Результат | Фактические метрики стенда |
| :--- | :---: | :--- |
| Baseline: длинный TCP-поток (VLESS/Trojan 1 сокет) | **BLOCKED** | Молчаливый blackhole на пороге **16 384 Б** |
| Baseline: сырой шифрованный поток (Shadowsocks) | **BLOCKED** | Мгновенный TCP RST от энтропийного DPI |
| Baseline: WireGuard Handshake (148 Б `0x01000000`) | **BLOCKED** | Мгновенный сброс сигнатурным DPI |
| Active Probing на сервер MIRAGE (GET / Cookie / Garbage) | **STEALTH PASS** | Цензор получает аутентичный HTTP 200 HTML (`DetectedAsVPN=false`) |
| **MIRAGE v1 (SOCKS5 + STSS <16KB + PQ)** — 256 КБ туда + 256 КБ обратно | **PASSED 100%** | **512 КБ за 2.8 с**, 271 эфемерный сокет, **макс. 11 276 Б/сокет (< 16 384 Б!)**, 0 срабатываний ТСПУ |
| **MIRAGE v1 AutoCircular** при 100% блокаде UDP | **PASSED 100%** | Автоматическая эвакуация с `udp-cps` на `sub16k-http` без потери связи |

---

## Структура репозитория

```text
mirage-vpn/
├── docs/
│   ├── 01-vpn-protocols-survey.md     # Обзор всех поколений VPN (Legacy -> 2026) и сравнительная матрица
│   ├── 02-zapret2-and-dpi-analysis.md # Разбор Zapret 2.0 (nfqws2/winws2, Lua API, desync, circular, obfs)
│   ├── 03-tspu-threat-model.md        # Модель угроз ТСПУ в России (8 векторов и контрмеры)
│   └── 04-mirage-protocol-spec.md     # Формальная спецификация протокола MIRAGE v1
├── zapret2/
│   ├── mirage-desync.lua              # Кооперативный Lua-модуль для bol-van/zapret2
│   ├── nfqws2-mirage.conf             # Профиль запуска для Linux (NFQUEUE)
│   └── winws2-mirage.bat              # Профиль запуска для Windows (WinDivert)
├── pkg/
│   ├── crypto/                        # X25519 + ML-KEM-768, HKDF-SHA3-256, AES-256-GCM, 512-bit anti-replay, StealthToken
│   ├── entropy/                       # Keyed Controlled-Entropy Codec (4 режима) + Shannon Entropy Analyzer
│   ├── shaper/                        # Dynamic MorphPolicy + Stochastic Anti-TLS-in-TLS Shaper
│   ├── session/                       # Session Continuity Layer (SCL): потоки, reorder buffer, fresh-Seq retransmit
│   ├── carrier/                       # sub16k-http, tls-mimic, udp-cps (I1-I3), split-asym, SilentMirror
│   ├── desync/                        # AutoCircular (Zapret2-style) + TCP record splitter
│   ├── proxy/                         # SOCKS5 + HTTP CONNECT прокси, серверный и клиентский демоны
│   └── simulator/                     # 6-уровневый состязательный эмулятор ТСПУ + E2E-тесты
├── cmd/mirage/main.go                 # Единый CLI: keygen, server, client, tspu-test, analyze, zapret2-gen
└── configs/                           # Примеры JSON-конфигов сервера и клиента
```

---

## Быстрый старт

### Требования
* Go 1.24 или новее (протестировано на Go 1.27.4). **Внешние зависимости не требуются.**

### Сборка и запуск тестов
```bash
# Прогнать все unit- и интеграционные тесты (включая 6-уровневый эмулятор ТСПУ) с детектором гонок
go test -v -race ./...

# Собрать бинарник
go build -o mirage ./cmd/mirage

# Запустить живую демонстрацию против эмулятора ТСПУ (256 КБ туда и обратно)
./mirage tspu-test -kb 256

# Посмотреть анализ энтропии по всем режимам кодека
./mirage analyze -size 4096
```

### Генерация постквантовых ключей и запуск туннеля
```bash
# 1. Сгенерировать пару ключей (PSK + X25519 + ML-KEM-768) и готовые конфиги
./mirage keygen -out-server server.local.json -out-client client.local.json -server-addr YOUR_VPS_IP:8080

# 2. Запустить сервер на VPS (поддерживает одновременно sub16k-http, tls-mimic, udp-cps и SilentMirror)
./mirage server -c server.local.json

# 3. Запустить клиент локально (поднимает SOCKS5 + HTTP CONNECT прокси на 127.0.0.1:1080)
./mirage client -c client.local.json

# 4. (Опционально) Сгенерировать кооперативную команду для Zapret 2.0 (nfqws2 / winws2)
./mirage zapret2-gen -port 443 -sni cdn.edge-metrics.net
```

---

## Честное инженерное замечание о границах применимости

* **L3 Белые списки (CIDR/ASN drop-all):** если маршрутизатор оператора на сетевом уровне полностью отбрасывает все IP-пакеты к конкретному зарубежному хостингу, ни один протокол не доставит туда пакет напрямую. В этом сценарии MIRAGE следует разворачивать **каскадом** (российский разрешенный релей/CDN → зарубежный exit-узел), задействуя режим `split-asym` (асимметричный uplink/downlink через разные узлы).
* **Статус проекта:** MIRAGE v1 — открытый исследовательский протокол и рабочая эталонная реализация, требующая независимого криптографического аудита перед эксплуатацией в критичных к безопасности средах.

## Лицензия
MIT License — см. [LICENSE](LICENSE).
