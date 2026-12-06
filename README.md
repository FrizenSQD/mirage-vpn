# MIRAGE v3 — Post-Quantum Anti-TSPU VPN Protocol: Bidirectional Tagged Desync, MultiPath Relays, Active Threshold Discovery & H2/uTLS

**MIRAGE** (*Morphing, Interleaved, Resilient Anti-DPI Gateway Engine*) — экспериментальный анти-DPI VPN-протокол на Go 1.26+ (`crypto/mlkem`, `refraction-networking/utls`, `golang.org/x/net/http2`), объединяющий проверенные практики современных антицензурных систем с 6 новыми инженерными механизмами, нацеленными на слабые места существующих решений.

> **Честное указание преемственности:** сама идея сессии, не привязанной к TCP/UDP-сокетам и переживающей их обрыв (`Session Continuity Layer`), была впервые формализована Дэвидом Файфилдом в работе **Turbo Tunnel (2020)** и применяется в Tor Snowflake и dnstt. MIRAGE v3 берет Turbo Tunnel за надежный фундамент и строит поверх него 6 новых механизмов.

---

## 6 новых инженерных подходов MIRAGE v3

1. **Двусторонний криптографический Desync без `autottl` ([mirage-tagged-desync.lua](zapret2/mirage-tagged-desync.lua), [tagged_fake.go](pkg/desync/tagged_fake.go)):**
   * Клиент (`nfqws2`/`winws2`) шлет фейк с **нормальным TTL и валидной контрольной суммой** (для DPI пакет неотличим от настоящего), но ставит NAT/CGNAT-инвариантную крипто-метку (8 раундов ARX-32 от `(key, dport, seq, ack, bucket_60s)`) в `IPv4 ip_id` (16 бит) + `TCP TSval` (32 бита).
   * На VPS работает **`nfqws2 --server`** (`--in-range=-d2`), который тихо отбрасывает помеченные фейки (`VERDICT_DROP`, ложное срабатывание $2^{-48}$) ДО попадания в TCP-стек Linux. Хрупкий подбор `autottl`/`badsum`/`md5sig` больше не нужен!
   * Ротацию стратегий на клиенте выполняет штатный оркестратор **`circular`** из `zapret-auto.lua` (`--in-range=-n4`, правильные флаги `NFQWS2_OPT` для Linux и `--wf-tcp-out`/`--wf-tcp-in` для Windows `winws2`, без вредного `wssize` на TLS 1.3 и без конфликтующего Go-сплита `ClientHello`).

2. **Активный бинарный поиск порога провайдера вместо зашитых «16 КБ» ([pkg/probe/threshold.go](pkg/probe/threshold.go)):**
   * Клиент бинарным поиском раздельно измеряет **downlink** и **uplink** пороги blackhole (`4 КБ .. 128 КБ`) и выставляет безопасный бюджет на **20% ниже найденного лимита**.
   * Если провайдер глушит только downlink (например, на 20 КБ), uplink не дробится вообще. Если blackhole отсутствует до 128 КБ — за 2 пробы включается скоростной Keep-Alive / HTTP/2.

3. **Анонимный коллективный ASN-оптимизатор — «коллективный blockcheck2» ([pkg/telemetry/asn_oracle.go](pkg/telemetry/asn_oracle.go)):**
   * Клиенты отправляют строго анонимный кадр `FrameASNReport` (`ASN → стратегия, измеренный порог, успех, RTT` — **без IP, UserID и истории**).
   * Сервер считает EWMA-рейтинг по каждому ASN и автоматически пушит рабочую стратегию и лимит новым клиентам того же оператора через `FrameMorphUpdate`.

4. **Мультипутевой роутинг через одноразовые «слепые» релеи ([pkg/carrier/multipath.go](pkg/carrier/multipath.go)):**
   * Одна логическая Turbo-Tunnel сессия разносится сразу по $N$ дешевым релеям в разных ASN (`mirage relay -listen :443 -exit EXIT:443`).
   * Релеи не имеют ключей и не видят `SessionID`. Число соединений к каждому IP падает в $N$ раз, а внезапная блокировка/смерть любого релея посреди передачи **не рвет пользовательские потоки**.

5. **Раннее предупреждение по активному зондированию (`ProbeSentinel`, [pkg/sentinel/probe_sentinel.go](pkg/sentinel/probe_sentinel.go)):**
   * `SilentMirror` передает аномалии (`400` мусор, `405` поддельные куки, replay) в `ProbeSentinel`. При обнаружении волны сканирования с нескольких IP цензора сервер заранее рассылает всем активным клиентам зашифрованный кадр `FrameMigrateHint` с резервными доменами/релеями **до блокировки текущего IP**.

6. **Реалистичное многомодальное CDN-распределение + доменный шардинг ([pkg/shaper/cdn_dist.go](pkg/shaper/cdn_dist.go)):**
   * Вместо неестественного обрыва всех сокетов ровно на `8–13 КБ` сэмплер воспроизводит реальное распределение HTTPS-трафика к CDN (5% микро 0.5–1.2 КБ, 35% мелкие 1.5–4.8 КБ, 45% средние 4.8–15 КБ, 15% крупные — динамически обрезаются сверху найденным порогом провайдера) и шардирует запросы по пулу доменов.

---

## Закрытые критические замечания безопасности и протокола

* **Нулевая корреляция между запросами одной сессии:** в [aead.go](pkg/crypto/aead.go) `SessionID` полностью убран из wire-заголовка (только неявный AAD AES-256-GCM), добавлен QUIC-style Header Protection (`HeaderSalt_12B`), а [codec.go](pkg/entropy/codec.go) использует 8-байтный случайный IV + потоковую маску `SHAKE256` перед кодированием (проверено на 200 POST-телах: `maxCommonPrefix = 1B`, `0` связанных пар).
* **Аутентичный браузерный TLS + HTTP/2 (`h2`) для CDN:** [tls_mimic.go](pkg/carrier/tls_mimic.go) и [h2_carrier.go](pkg/carrier/h2_carrier.go) используют `refraction-networking/utls v1.8.2` (`HelloChrome_Auto` с RFC 8701 GREASE, `HelloFirefox_Auto`, `HelloIOS_Auto`) + `golang.org/x/net/http2` с XMUX-ротацией пула соединений. Самоподписанные сертификаты запрещены по умолчанию (`allow_self_signed: false`).
* **RFC/nginx-корректный `SilentMirror`:** `400 Bad Request` на мусор, `404 Not Found` на чужие GET-пути, `405 Not Allowed` с нулевым оракулом на POST/поддельные Cookie/Replay, `200 OK` на `GET /`, и прямое TCP-зеркалирование на локальный `nginx`/`caddy` через `decoy_addr`.
* **Многопользовательский режим с мгновенным отзывом:** [users.go](pkg/crypto/users.go) (`UserRegistry`, 40-байтные несвязываемые токены с O(1) проверкой и мгновенным закрытием сессий при `RevokeUser`).
* **SOCKS5 `UDP ASSOCIATE` (RFC 1928):** полноценное туннелирование клиентского UDP (DNS, VoIP, игры) в [socks5.go](pkg/proxy/socks5.go).
* **Серверная защита:** SSRF-фильтр с защитой от DNS rebinding ([dial_policy.go](pkg/proxy/dial_policy.go), блокирует `127.0.0.0/8`, `::1`, `169.254.0.0/16`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`), TTL/LRU сборщик мусора сессий (`SessionStore`), типизированная классификация сетевых ошибок ([neterr.go](pkg/desync/neterr.go)) и 0 новых TCP-соединений в простое.

---

## Результаты локального регрессионного аудит-стенда (`go test -count=1 -race ./...`)

> **Важная оговорка:** встроенный стенд (`pkg/simulator`) — это локальный регрессионный инструмент для воспроизводимой проверки свойств кода (а не замена полевым тестам на реальных ISP РФ).

| Тест / Модуль | Статус (`-race`) | Подтвержденные метрики |
| :--- | :---: | :--- |
| `pkg/desync` — Tagged Bidirectional Desync | **PASS** | NAT-инвариантный ARX-32 (Go ↔ Lua), `0 / 50 000` ложных сбросов с TCP TS |
| `pkg/probe` — Binary ISP Threshold Discovery | **PASS** | Точно находит 16 КБ, 28 КБ, асимметричный 20 КБ down-only, и чистый ISP за 2 пробы |
| `pkg/telemetry` — Collective ASN Oracle | **PASS** | Автоматическая адаптация EWMA-рейтинга стратегий по ASN при новой блокировке |
| `pkg/shaper` — CDN Distribution & Sharding | **PASS** | Разнообразный профиль (<1.5K / 1.5–5K / 5–12.8K / >20K), 3-доменный шардинг |
| `pkg/carrier` — MultiPath Blind Relays | **PASS** | 96 КБ доставлены без обрыва после **убийства Relay-1 посреди передачи** (`R1=14, R2=45, R3=29`) |
| `pkg/carrier` — HTTP/2 + uTLS Chrome | **PASS** | Согласован `HTTP/2.0`, 64 КБ за 0.17 с, XMUX-ротаций пула = 2, `ClientHello` с GREASE (1794 Б) |
| `pkg/sentinel` — Early-Warning ProbeSentinel | **PASS** | `FrameMigrateHint` доставлен живому клиенту при сканировании с 3 IP + replay |
| `pkg/crypto` — PQ + HeaderProtect + UserRegistry | **PASS** | X25519+ML-KEM-768, 0 открытых `SessionID`, отзыв Алисы без влияния на Боба |
| `pkg/proxy` — SOCKS5 UDP ASSOCIATE + SSRF + TLS | **PASS** | E2E UDP-эхо через SOCKS5, блокировка 10 SSRF-векторов, запрет тихого self-signed |
| `pkg/simulator` — Full-Stream Audit + 60ms WAN RTT | **PASS** | 0 idle-сокетов, `maxCommonPrefix=1B` по 200 POST-телам, `Garbage -> 400 Bad Request`, `RealReplay -> 405`, 64 КБ при 60 мс RTT |

---

## Что ещё остается в Roadmap (честный список пробелов)

По сравнению со зрелыми экосистемами (Xray / sing-box / Amnezia / Hysteria2) в MIRAGE v3 ещё **не реализованы**:
* **Заимствование чужого TLS-сертификата без своего домена** (как в XTLS-REALITY / ShadowTLS v3) — сейчас `tls-mimic`/`h2` требуют свой домен с валидным CA-сертификатом (Let's Encrypt) или работу за CDN.
* **Специализированный контроль перегрузки** (BBR / Brutal CC для UDP-CPS, как в Hysteria2 / TUIC).
* **Системный клиентский слой:** TUN-интерфейс (L3), split-routing, защита от DNS-утечек, мобильные клиенты (Android/iOS) и формат подписок.
* **Полевые испытания** на реальных мобильных и проводных операторах РФ (включая связку `nfqws2 --server` + `blockcheck2`).

---

## Быстрый старт

```bash
# Полный прогон всех 11 пакетов с детектором гонок
go test -count=1 -v -race ./...

# Сборка бинарника
go build -o mirage ./cmd/mirage

# 1. Генерация PQ-ключей и конфигов
./mirage keygen -out-server server.local.json -out-client client.local.json \
  -server-addr your-domain.example:443 -decoy-host your-domain.example

# 2. Генерация корректных команд Zapret 2.0 (nfqws2 --server + клиент nfqws2/winws2 с circular)
./mirage zapret2-gen -port 443

# 3. Запуск одноразового слепого релея на дополнительном VDS
./mirage relay -listen 0.0.0.0:443 -exit EXIT_SERVER_IP:443

# 4. Локальный регрессионный аудит-стенд (с симуляцией WAN RTT 60 мс)
./mirage tspu-test -kb 64 -rtt-ms 60
```

## Лицензия
MIT License — см. [LICENSE](LICENSE).
