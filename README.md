# MIRAGE v3.1 — Экспериментальный постквантовый анти-DPI VPN-протокол

**MIRAGE** (*Morphing, Interleaved, Resilient Anti-DPI Gateway Engine*) — открытый исследовательский VPN/прокси-протокол на Go 1.26+ (`crypto/mlkem`, `refraction-networking/utls`, `golang.org/x/net/http2`), реализующий сокетно-независимые сессии поверх нескольких транспортов, двустороннюю криптографическую интеграцию с **Zapret 2.0 (`bol-van/zapret2`)** и адаптацию к пороговым ограничениям провайдеров.

> **Преемственность:** архитектура сокетно-независимой сессии (`Session Continuity Layer`) опирается на модель **Turbo Tunnel** (David Fifield, 2020), используемую в Tor Snowflake и dnstt.

---

## Реально работающие и сквозным образом подключённые возможности (v3.1)

Каждая перечисленная ниже функция подключена end-to-end между клиентом и сервером и проверена интеграционными тестами с `-count=1 -race`:

1. **Постквантовая криптография и защита от связывания запросов ([pkg/crypto](pkg/crypto), [pkg/entropy](pkg/entropy)):**
   * 1-RTT гибридный хендшейк **X25519 + ML-KEM-768 (FIPS 203)** + **HKDF-SHA3-256** + **AES-256-GCM** + эпохальная ротация ключей (PFS) + 512-битное окно anti-replay + QUIC-подобная ретрансмиссия со свежим `Seq`/`Nonce`.
   * **Header Protection:** `SessionID` не передается в теле wire-пакета открытым текстом (привязан только в неявном AAD), а `Epoch | Seq | Flags` маскируются одноразовой маской на каждый пакет (`HeaderSalt_12B`).
   * **IND-CPA рандомизация кодека энтропии:** каждый вызов `Codec.Encode` генерирует свежий 8-байтный IV + потоковую маску `SHAKE256` (на 200 POST-телах одной сессии `maxCommonPrefix = 1B`, `0` связанных пар).

2. **Многопользовательский режим с реальным отзывом доступа ([pkg/crypto/users.go](pkg/crypto/users.go), [pkg/carrier/carrier.go](pkg/carrier/carrier.go)):**
   * Когда на сервере заданы пользователи (`users` в `server.json`), **общий 32-байтный PSK-токен строго отклоняется** — принимаются только персональные 40-байтные несвязываемые токены (`user_id_hex` + `user_secret`), которые клиенты формируют автоматически (`PublicBundle.GenerateKnockToken`).
   * `RevokeUser(uid)` мгновенно закрывает активные сессии отозванного пользователя и переводит все его новые попытки в `SilentMirror`, не затрагивая других пользователей.

3. **Двусторонний криптографический Desync для Zapret 2.0 ([zapret2/mirage-tagged-desync.lua](zapret2/mirage-tagged-desync.lua), [pkg/desync/tagged_fake.go](pkg/desync/tagged_fake.go)):**
   * Клиентские конфиги ([nfqws2-client.conf](zapret2/nfqws2-client.conf) с `NFQWS2_OPT`, [winws2-client.bat](zapret2/winws2-client.bat) с `--wf-tcp-out`/`--wf-tcp-in`) ставят штатный оркестратор `circular` **строго до `--payload=tls_client_hello`** с `--in-range=-s5556` (чтобы входящие пустые RST доходили до детектора), без `wssize` и без конфликтующего Go-сплита `ClientHello`.
   * Метка фейка (`IPv4 ip_id` 16 бит + `TCP TSval` 32 бита) вычисляется стандартным встроенным примитивом zapret2 **`hkdf("sha256", salt, key, info, 6)`** без привязки к часам (только `(dport, seq, ack)`). Серверный `nfqws2 --server` ([nfqws2-server.conf](zapret2/nfqws2-server.conf)) тихо отбрасывает помеченные фейки (`VERDICT_DROP`).
   * **Известные ограничения метки:** работает только на **IPv4** (в IPv6 нет `ip_id`); в Windows TCP Timestamps выключены по умолчанию (остаются 16 бит `ip_id`, ~1 ложный дроп на 65 536 первых пакетов — включается через `netsh int tcp set global timestamps=enabled`); может сломаться, если NAT/middlebox переписывает `ip_id`/`seq`; скачок `ip_id`/`TSval` отличается от последовательных счетчиков ОС (инженерный компромисс вместо хрупкого `autottl`).

4. **Активный бинарный поиск порога провайдера ([pkg/probe/threshold.go](pkg/probe/threshold.go), `CalibrateThreshold` в [sub16k_http.go](pkg/carrier/sub16k_http.go)):**
   * При `"auto_probe_threshold": true` клиент реально прогоняет бинарный поиск (`4 КБ .. 128 КБ`) против калибровочного эндпоинта сервера (раздельно downlink и uplink), выставляя бюджет на **20% ниже найденного порога** (или включая Keep-Alive на чистом канале).
   * Эвристическое многомодальное распределение размеров соединений (`CDNTrafficSampler`, подключено и в `Sub16KHTTPClient`, и в `MultiPathClient`) сглаживает гистограмму размеров ниже найденного порога (веса распределения — эвристическая модель, настраиваемая оператором).

5. **Коллективный ASN-оракул с защитой от отравления ([pkg/telemetry/asn_oracle.go](pkg/telemetry/asn_oracle.go)):**
   * Клиенты с заданным `client_asn` передают ASN в хендшейке и отправляют `FrameASNReport`; сервер назначает `reporterID` самостоятельно (1 голос на пользователя, кворум `MinDistinctReporters >= 2` против отравления) и пушит коллективно найденный бюджет **новым клиентам того же ASN** через `FrameMorphUpdate`.
   * **Честная оговорка о приватности:** сервер на транспортном уровне неизбежно видит IP подключенного клиента; агрегация хранится только по ASN без сохранения IP и истории.

6. **Мультипутевой пул релеев ([pkg/carrier/multipath.go](pkg/carrier/multipath.go), `mirage relay`) и `ProbeSentinel` ([pkg/sentinel/probe_sentinel.go](pkg/sentinel/probe_sentinel.go)):**
   * `MultiPathClient` распределяет соединения одной сессии по $N$ релеям без ключей расшифровки и переживает внезапную гибель любого релея без обрыва потока.
   * **Честная оговорка о релеях:** релей не видит содержимое и `SessionID`, но **видит IP клиента и тайминги** (это не zero-knowledge на L3/L4); в TLS-режиме SNI должен соответствовать домену/сертификату, привязанному к этому релею/CDN, иначе возникнет несовпадение IP↔SNI.
   * **Защита `ProbeSentinel` от ловушки цензора:** автоматическая рассылка `FrameMigrateHint` срабатывает **только на подтвержденные in-path replay-атаки** (повтор ранее перехваченного валидного токена, а не на публичные `400`/`405` с произвольных IP). На клиенте `SetOnMigrateHint` подключен к `MultiPathClient.ReplaceRelays` (при явном `allow_auto_migrate: true`).

7. **Носители, RFC/nginx-корректный `SilentMirror`, SOCKS5 `UDP ASSOCIATE` и безопасность сервера:**
   * **HTTP/2 (`h2`) поверх `uTLS` ([h2_carrier.go](pkg/carrier/h2_carrier.go)):** поддерживает ротацию и по числу запросов, и по **байтовому бюджету (`h2_max_bytes_per_conn`)** для выживания под пороговыми ограничениями. **Честная оговорка:** TLS-рукопожатие формирует `uTLS` (Chrome с GREASE), но сам слой HTTP/2-фреймов взят из `golang.org/x/net/http2` (чьи `SETTINGS` и порядок псевдозаголовков отличаются от реального Chrome — для маскировки H2-отпечатка рекомендуется CDN или nginx перед сервером).
   * **SOCKS5 TCP CONNECT + `UDP ASSOCIATE` (RFC 1928)** на `127.0.0.1` ([socks5.go](pkg/proxy/socks5.go)).
   * **Серверная защита:** запрет тихих self-signed сертификатов (`allow_self_signed: false`), SSRF-фильтр с защитой от DNS rebinding ([dial_policy.go](pkg/proxy/dial_policy.go)), TTL/LRU сборщик мусора в `SessionStore`, типизированная обработка сетевых ошибок ([neterr.go](pkg/desync/neterr.go)), 0 TCP-соединений в простое, RFC/nginx статусы `SilentMirror` (`400`/`404`/`405`/`200`).

---

## Честный список ограничений и открытых задач (Roadmap)

* **Нет заимствования чужого TLS-сертификата без собственного домена** (как в XTLS-REALITY / ShadowTLS v3) — для `tls-mimic`/`h2` нужен свой домен с валидным CA-сертификатом или CDN.
* **Нет нативного браузерного стека HTTP/2** (уровня Chromium/NaiveProxy) — отпечаток H2-фреймов соответствует `x/net/http2`.
* **Нет специализированного контроля перегрузки** (BBR / Brutal CC в `udp-cps`).
* **Нет системной клиентской обвязки:** L3 TUN, split-routing, защита DNS, мобильные клиенты, подписки.
* **Не проводились полевые испытания на реальных операторах РФ:** встроенный `pkg/simulator` — это локальный регрессионный стенд для воспроизводимой проверки кода, а не доказательство работы на конкретном ISP.

---

## Быстрый старт и проверка

```bash
# Полный прогон всех 11 пакетов (включая E2E отзыв пользователей, live 24KB бинарный пробер,
# коллективный ASN-оракул, ProbeSentinel-миграцию, MultiPath, H2+uTLS, SOCKS5 UDP ASSOCIATE и SSRF)
go test -count=1 -v -race ./...

# Сборка бинарника
go build -o mirage ./cmd/mirage

# Генерация ключей, конфигов и корректных команд Zapret 2.0 (nfqws2 --server + клиент circular)
./mirage keygen -out-server server.local.json -out-client client.local.json
./mirage zapret2-gen -port 443

# Запуск локального регрессионного стенда (с симуляцией WAN RTT 60 мс)
./mirage tspu-test -kb 64 -rtt-ms 60
```

## Лицензия
MIT License — см. [LICENSE](LICENSE).
