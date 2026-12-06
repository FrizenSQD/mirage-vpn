# MIRAGE v4.0 — Постквантовый анти-DPI VPN-протокол и Android-клиент

**MIRAGE** (*Morphing, Interleaved, Resilient Anti-DPI Gateway Engine*) — открытый VPN/прокси-протокол на Go 1.26+ (`crypto/mlkem`, `refraction-networking/utls`, `golang.org/x/net/http2`), реализующий сокетно-независимые постквантовые сессии (`Session Continuity Layer`), Zero-Shared-PSK многопользовательскую аутентификацию, прозрачное автовосстановление сессий, двустороннюю криптографическую интеграцию с **Zapret 2.0 (`bol-van/zapret2`)**, персистентный loopback Admin Control Plane, отечественный split-routing и нативное Android-приложение (`VpnService` + Go/gVisor L3 TUN).

> **Преемственность:** архитектура сокетно-независимой сессии (`Session Continuity Layer`) опирается на модель **Turbo Tunnel** (David Fifield, 2020), используемую в Tor Snowflake и dnstt.

---

## Реально работающие и сквозным образом подключённые возможности (v4.0)

Все перечисленные ниже возможности подключены end-to-end между клиентом и сервером и проверены полным набором юнит-, интеграционных и приёмочных тестов (`13` пакетов, `go test -count=1 -v -race ./...`):

1. **Постквантовая криптография и Zero-Shared-PSK изоляция пользователей ([pkg/crypto](pkg/crypto), [pkg/sharelink](pkg/sharelink)):**
   * 1-RTT гибридный хендшейк **X25519 + ML-KEM-768 (FIPS 203)** + **HKDF-SHA3-256** + **AES-256-GCM** + эпохальная ротация ключей (PFS) + 512-битное окно anti-replay + QUIC-подобная ретрансмиссия со свежим `Seq`/`Nonce`.
   * **Header Protection + IND-CPA кодек:** `SessionID` никогда не передаётся в теле wire-пакета открытым текстом (привязан в неявном AAD), `Epoch | Seq | Flags` маскируются одноразовой маской (`HeaderSalt_12B`), а каждый вызов `Codec.Encode` добавляет свежий 8-байтный IV + потоковую маску `SHAKE256`.
   * **Zero-Shared-PSK (v4.0):** в multi-user режиме общий `PSK` полностью удалён из клиентских конфигов и ссылок `mirage://v1/...` (`sharelink.Encode` автоматически вырезает `psk`). Клиент формирует **56-байтный `SealedUserToken`** (`ephemeralX25519Pub(32B) || maskedUID(8B) || HMAC-SHA3-256(userSecret)(16B)`), который сервер открывает за `O(1)` через `serverX25519Priv`. Даже злоумышленник с купленной подпиской не получает общего секрета и не может раскрыть чужой `UID`, расшифровать чужие обёртки UDP или связать запросы других пользователей.

2. **Прозрачное автовосстановление сессии без перезапуска прокси/VPN ([pkg/carrier](pkg/carrier), [pkg/proxy/client.go](pkg/proxy/client.go), [pkg/proxy/socks5.go](pkg/proxy/socks5.go)):**
   * Если сервер забыл сессию (простой > 5 мин / TTL 300с, перезапуск сервера или переезд на независимый резервный сервер с теми же ключами), сервер проверяет криптографический токен **до** поиска сессии и отвечает валидному клиенту `200 OK` + `{"status":"reauth"}`. Неавторизованные запросы и зонды по-прежнему уходят в `SilentMirror` (`400`/`404`/`405`) — факт работы VPN не раскрывается.
   * Клиент сериализует восстановление под `reconnectMu` (с backoff `150ms..3s`), выполняет новый 1-RTT PQ-хендшейк и горячо подменяет сессию в `LocalProxy.SwapSession` и Android TUN (`OnSessionChanged`) без перезапуска приложения.

3. **Устойчивость к сдвигу часов клиента ([pkg/crypto/stealth.go](pkg/crypto/stealth.go), [pkg/carrier/sub16k_http.go](pkg/carrier/sub16k_http.go), [pkg/carrier/h2_carrier.go](pkg/carrier/h2_carrier.go)):**
   * Нативное окно приёма токенов расширено до **±5 минут** (`60s` бакеты, ±5 бакетов, `replayCacheTTL = 11m`).
   * Если системные часы клиента сбиты сильнее 90 секунд (вплоть до часов или суток), клиент автоматически вычисляет `clockOffset` по стандартному HTTP-заголовку `Date:` из ответа сервера и повторяет запрос без дополнительных эндпоинтов.

4. **Персистентный Loopback Admin API ([pkg/proxy/admin.go](pkg/proxy/admin.go), [pkg/proxy/server.go](pkg/proxy/server.go), `mirage admin`):**
   * `admin_listen` строго ограничен `127.0.0.1` / `[::1]` и защищён константно-временным Bearer `admin_token` (от 16 символов); через туннель пользователи до него не дотянутся из-за SSRF-фильтра.
   * Операции `mirage admin add` и `mirage admin revoke` мгновенно применяются в рантайме (активные сессии отозванного пользователя закрываются сразу, остальные клиенты не затрагиваются) **и атомарно сохраняются на диск** (`users_file` или `server.json` через `CreateTemp` + `Sync` + `Chmod(0600)` + `Rename`), полностью переживая перезапуск сервера. Исправлена работа `add` при изначально пустом реестре пользователей.

5. **Надёжный транспортный уровень, асинхронный UDP и защита от угона даунлинка ([pkg/session/scl.go](pkg/session/scl.go), [pkg/proxy/server.go](pkg/proxy/server.go), [pkg/carrier/udp_cps.go](pkg/carrier/udp_cps.go)):**
   * **Без deadlock под высокой нагрузкой:** в `Session` выделена неблокирующая приоритетная очередь `ctrlCh` (`4096`) для `ACK`/`StreamOpenOK`/`MorphUpdate`/`MigrateHint`, очередь данных `sendCh` (`4096`) и флаг `dispatched`, устраняющий преждевременный retransmission storm.
   * **Асинхронный UDP на сервере:** обработчик `OnDatagram` выполняется в отдельных горутинах с семафором (`256`), поэтому один молчащий UDP-узел (2с таймаут) не замораживает остальных пользователей.
   * **Защита `UDPCPSServer` от спуфинга:** адрес даунлинка (`s.peers[sid]`) обновляется **строго после** успешной AEAD- и anti-replay проверки (`IngestWirePacketDetailed`) — повторённый или подделанный пакет со спуфнутого IP не может угнать чужой даунлинк.

6. **Неблокирующая стелс-калибровка, лимит пакетов и честный сетевой RTT ([pkg/probe/threshold.go](pkg/probe/threshold.go), [pkg/telemetry/asn_oracle.go](pkg/telemetry/asn_oracle.go)):**
   * **Мгновенный старт (`"background_probe": true`):** клиент завершает `Connect()` за 1-RTT и запускает стелс-калибровку порога (`4 КБ .. 128 КБ`) в фоне, не блокируя открытие первых страниц. Медленные каналы по-прежнему защищены от ложного blackhole через `progressDeadlineConn` (`StallTimeout = 2s`, `MaxTrialTime = 15s`, `RetriesPerStep = 2`).
   * **Лимит пакетов на сокет (`max_packets_per_conn`):** в дополнение к байтовому бюджету (`h2_max_bytes_per_conn` / `sub16k`) носители `Sub16KHTTPClient` и `H2Client` умеют ротировать TCP/H2-соединения по оценке числа пакетов — защита от порогов ТСПУ по количеству пакетов на поток.
   * **Честный сетевой RTT и непрерывная ASN-телеметрия:** сервер отдаёт время удержания long-poll в стандартном заголовке `Server-Timing: app;dur=<ms>`, клиент вычитает его из замера RTT и периодически обновляет `FrameASNReport` (после первых 3 обменов, а затем при появлении ошибок или каждые 10+ новых обменов). Голосуют только авторизованные пользователи multi-user реестра с кворумом `MinDistinctReporters >= 2`.

7. **RU Split-Routing и нативный Android-клиент ([pkg/routing/ru_bypass.go](pkg/routing/ru_bypass.go), [android/](android/)):**
   * **ПК (`"bypass_ru": true`):** локальные/приватные подсети, домены `.ru`/`.рф`/`.su`/`.by`, российские банки, маркетплейсы и государственные сервисы идут напрямую мимо VPN, снижая риск попадания выходного IP сервера в телеметрию отечественных сервисов.
   * **Android (`com.mirage.vpn`, `android/`):** нативный L3 `VpnService` + встроенное Go/CGO ядро (`libmirage.so` на `tun2socks/v2` + `gVisor` netstack), импорт Zero-PSK ссылок `mirage://v1/...`, DNS-over-TCP без утечек, переключатель режимов `TLS-Mimic:2083` ↔ `HTTP/2:2096`, горячая подмена сессии при реконнекте (`OnSessionChanged`) и тумблер исключения российских банков/маркетплейсов/сервисов (`addDisallowedApplication`).

8. **Двусторонний криптографический Desync (Zapret 2.0), MultiPath, `ProbeSentinel` и защита сервера:**
   * Конфиги Zapret 2.0 ([zapret2/](zapret2/)) с метками на встроенном `hkdf("sha256", ...)` (без зависимости от часов; ограничения: только IPv4, на Windows требуется `timestamps=enabled`, чувствительность к NAT-перезаписи `ip_id`/`seq`).
   * `MultiPathClient` по пулу релеев (релеи не видят содержимое и `SessionID`, но видят IP клиента и тайминги), `ProbeSentinel` + миграция (`FrameMigrateHint` / `mirage admin migrate`) на всех TCP/TLS/H2-носителях.
   * Запрет тихих self-signed сертификатов, SSRF-фильтр с защитой от DNS rebinding ([dial_policy.go](pkg/proxy/dial_policy.go)), TTL/LRU сборщик мусора `SessionStore`, 0 TCP-соединений в простое, RFC/nginx-корректный `SilentMirror`.

---

## Честный список ограничений и открытых задач (Roadmap)

* **Ручной `client_asn`:** клиент не определяет собственный ASN автоматически (нужна опциональная локальная GeoIP/ASN-база без внешних сетевых запросов).
* **Нет заимствования чужого TLS-сертификата без собственного домена** (уровня XTLS-REALITY / ShadowTLS v3) — для `tls-mimic`/`h2` нужен свой домен с валидным CA-сертификатом или CDN.
* **Стек HTTP/2 на уровне `x/net/http2`:** TLS-рукопожатие формирует `uTLS` (Chrome с GREASE), но слой HTTP/2-фреймов взят из `golang.org/x/net/http2` (чьи `SETTINGS` и порядок псевдозаголовков отличаются от Chromium/NaiveProxy — для полной маскировки H2 рекомендуется CDN или nginx перед сервером).
* **Миграция на сервер с другими ключами:** `FrameMigrateHint` намеренно передаёт только адрес/домен, но не новый публичный ключ (чтобы исключить MITM); переезд на независимый сервер с тем же ключевым материалом работает полностью прозрачно (через авто-`reauth`), а для узлов с разными ключами требуется список доверенных узлов в профиле.
* **Нет специализированного congestion control** (BBR / Brutal CC в `udp-cps`) и нет десктопного L3 TUN-адаптера (на Windows/Linux/macOS клиент работает как локальный SOCKS5/HTTP прокси; нативный L3 TUN реализован для Android).
* **Зависимость от конкретного провайдера:** встроенный `pkg/simulator` — детерминированный регрессионный стенд для проверки кода; реальная проходимость через ТСПУ зависит от конкретного ASN, репутации IP/домена сервера и текущих фильтров провайдера.

---

## Быстрый старт и проверка

```bash
# Полный прогон всех 13 пакетов с детектором гонок (включая v4.0 приёмочные тесты D1-D9)
go vet ./...
go test -count=1 -v -race ./...

# Сборка CLI-бинарника
go build -o mirage ./cmd/mirage

# Генерация ключей, конфигов (включая admin_token) и конфигов Zapret 2.0
./mirage keygen -out-server server.local.json -out-client client.local.json
./mirage zapret2-gen -port 443

# Runtime-управление пользователями с атомарным сохранением на диск (loopback Admin API)
./mirage admin -c server.local.json list
./mirage admin -c server.local.json add -label alice
./mirage admin -c server.local.json revoke -uid <16-hex>
./mirage admin -c server.local.json sentinel
./mirage admin -c server.local.json migrate -backups relay2.example:443 -domains cdn2.example

# Запуск локального регрессионного стенда (с симуляцией WAN RTT 60 мс)
./mirage tspu-test -kb 64 -rtt-ms 60
```

## Лицензия
MIT License — см. [LICENSE](LICENSE).
