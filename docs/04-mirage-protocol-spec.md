# Спецификация протокола MIRAGE v1
### Morphing, Interleaved, Resilient Anti-DPI Gateway Engine

**Версия:** `1.0-draft`  
**Статус:** Экспериментальная инженерная спецификация и эталонная реализация (Go 1.24+, zero-deps)

---

## 1. Философия и главный новый подход

Все существующие VPN- и прокси-протоколы (WireGuard, OpenVPN, Trojan, VLESS+Reality, AnyTLS, TrustTunnel) связывают жизненный цикл зашифрованного канала с **долгоживущим транспортным потоком** (одним TCP-соединением или одним UDP 5-tuple). Современные комплексы ТСПУ бьют именно в эту точку:
1. Пропускают хендшейк, но **глушат TCP-соединение на 16 КБ** (Saturation Point Blackhole).
2. Накапливают статистику длинного потока (соотношение up/down, энтропию, TLS-in-TLS ступеньки, keepalive-ритм) и блокируют его ML-классификатором.
3. Привязываются к статичным схемам обфускации или отпечаткам uTLS.

**MIRAGE v1** вводит новую 5-уровневую архитектуру — **STSS (Sub-Threshold Session Splicing) + Co-Operative Desync**:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ Layer 7 (App Proxy):  SOCKS5 (TCP+UDP) / HTTP CONNECT / IP TUN (будущ.)    │
├────────────────────────────────────────────────────────────────────────────┤
│ Layer 6 (SCL):        Session Continuity Layer                             │
│                       - Логическая сессия 128-bit SessionID                │
│                       - Независима от TCP/UDP сокетов                      │
│                       - Мультиплексор потоков (StreamID) + UDP Datagrams   │
│                       - Скользящее окно доставки, Reorder Buffer, ACK/RTX  │
├────────────────────────────────────────────────────────────────────────────┤
│ Layer 5 (Crypto):     Post-Quantum Hybrid AEAD + Stealth Knock             │
│                       - Handshake: X25519 + ML-KEM-768 (NIST FIPS 203)     │
│                       - KDF: HKDF-SHA3-256 + Epoch Key Ratcheting (PFS)    │
│                       - Cipher: AES-256-GCM + 128-bit Anti-Replay Window   │
│                       - Stealth Auth: HMAC-SHA3-256(PSK, bucket || nonce)  │
├────────────────────────────────────────────────────────────────────────────┤
│ Layer 4 (Morphing):   Dynamic Shaper + Keyed Entropy Codec                 │
│                       - AnyTLS-style Dynamic Padding/Splitting (серверный  │
│                         push MorphPolicyUpdate) + FrameChaff               │
│                       - Sudoku-inspired Keyed Bijective Entropy Codec      │
│                         (Raw / PrintableASCII / JSONMimic / Balanced)      │
├────────────────────────────────────────────────────────────────────────────┤
│ Layer 3 (Carriers):   Sub-Threshold Ephemeral Multi-Carrier Scheduler      │
│                       - sub16k-http : короткие HTTP запросы < 13 КБ/сокет  │
│                       - tls-mimic   : TLS + split + SilentMirror Fallback  │
│                       - udp-cps     : AmneziaWG-style CPS I1..I5 + morph   │
│                       - split-asym  : XHTTP-style раздельный Up / Down     │
│                       - AutoCircular: Zapret2-style ротация при сбоях      │
├────────────────────────────────────────────────────────────────────────────┤
│ Layer 2 (Co-op L3/4): Опциональный модуль Zapret 2.0 (mirage-desync.lua)   │
│                       fake + autottl + hostfakesplit + wssize + tcp_ts_up  │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Криптографическая подсистема (`pkg/crypto`)

### 2.1 Идентификаторы и ключи сервера
Каждый сервер MIRAGE владеет постоянным набором ключей:
* `PSK` (32 байта) — разделяемый секрет группы/клиента для нулевой утечки аутентификации (Stealth Knock) и усиления постквантовой стойкости (аналог `Noise_IKpsk2`).
* `S_x25519` — статическая ключевая пара X25519 (32 байта private / 32 байта public).
* `S_mlkem` — статическая ключевая пара **ML-KEM-768** (FIPS 203: 64-байтный seed / 1184-байтный encapsulation key).

### 2.2 Zero-Probe Stealth Auth Knock (Защита от Active Probing и Replay)
Перед обработкой любого нового carrier-соединения клиент формирует 32-байтный `StealthToken`:

```
bucket   = uint64_be( floor( unix_timestamp_sec / 30 ) )   // 30-секундное окно
nonce    = CSPRNG(16 bytes)
tag      = HMAC-SHA3-256(PSK, "mirage-v1-knock" || bucket || nonce || carrier_type)[0:16]
token    = nonce (16B) || tag (16B)                       // 32 байта, неотличим от случайных байт
```

**Проверка на сервере:**
1. Сервер проверяет `tag` для `bucket ∈ {now-1, now, now+1}` (допуск рассинхронизации часов ±30 сек) за константное время (`subtle.ConstantTimeCompare`).
2. Проверяет `nonce` в кольцевом **Replay Cache** (TTL 120 сек). Если `nonce` уже встречался — **отклонение (replay attack!)**.
3. **SilentMirror Fallback:** если токен отсутствует, неверен или повторен, сервер **никогда не отправляет ошибку протокола MIRAGE** — для TCP/HTTP/TLS-носителей он прозрачно зеркалирует поток на настроенный легитимный decoy-ресурс (либо отдает аутентичный веб-контент), а для UDP — молча отбрасывает пакет (или отвечает decoy-ответом).

### 2.3 Гибридный постквантовый хендшейк (1-RTT PQ-Hybrid)

```
Клиент                                                        Сервер
──────                                                        ──────
1. Генерирует эфемерную X25519 пару (ce_priv, ce_pub)
2. Инкапсулирует ML-KEM-768: (ss_pq, ct_pq) = Encaps(S_mlkem_pub)
3. Вычисляет DH1 = X25519(ce_priv, S_x25519_pub)
4. Выводит предварительный ключ init_key = HKDF-SHA3-256(
       secret = DH1 || ss_pq || PSK,
       salt   = "mirage-v1-init",
       info   = ce_pub || ct_pq
   )
5. Шифрует ClientHelloPayload (SessionID, ClientCapabilities,
   Timestamp, PreferredPolicy) ключом init_key (AES-256-GCM)
   ──── ClientInit (StealthToken || ce_pub || ct_pq || enc_payload) ────►

                                     6. Проверяет StealthToken + ReplayCache
                                     7. ss_pq = Decaps(S_mlkem_priv, ct_pq)
                                     8. DH1 = X25519(S_x25519_priv, ce_pub)
                                     9. Выводит init_key, расшифровывает payload
                                    10. Генерирует эфемерную X25519 (se_priv, se_pub)
                                    11. Вычисляет DH2 = X25519(se_priv, ce_pub) (PFS!)
                                    12. Выводит MasterSecret и сессионные ключи:
                                        master = HKDF-SHA3-256(
                                          DH1 || DH2 || ss_pq || PSK,
                                          salt = transcript_hash,
                                          info = "mirage-v1-session"
                                        )
                                        K_c2s, K_s2c, K_entropy = HKDF-Expand(master)
                                    13. Формирует начальную MorphPolicy (динамический
                                        паддинг + бюджет байт + режим энтропии)
   ◄─── ServerAccept (se_pub || enc_accept(SessionID, MorphPolicy)) ─────

14. Вычисляет DH2 = X25519(ce_priv, se_pub), выводит K_c2s, K_s2c, K_entropy.
    Сессия установлена! Далее ВСЕ carrier-соединения прикрепляются к SessionID.
```

> **Свойства безопасности:**
> * **Post-Quantum IND-CCA2:** защита от атак *Harvest Now, Decrypt Later* за счет ML-KEM-768.
> * **Perfect Forward Secrecy (PFS):** эфемерный X25519 обмен (`DH2`) + периодическая эпохальная перегенерация ключей (`FrameRekey` через `HKDF-Expand(epoch_secret, "ratchet" || epoch+1)`).
> * **Zero Cleartext Metadata:** `SessionID`, политики морфинга и прикладные данные никогда не передаются открытым текстом.

### 2.4 Формат зашифрованной SCL-записи (Wire Packet v2 — QUIC-Style Header Protection)

Чтобы исключить связывание запросов одной сессии по телу пакета, **`SessionID` никогда не передается в wire-пакете открытым текстом** (он привязывается криптографически только внутри неявного `AAD` шифра `AES-256-GCM`), а поля `Epoch`, `Seq` и `Flags` маскируются одноразовой маской (аналог QUIC Header Protection, RFC 9001 §5.4):

```
┌─────────────────┬──────────────────────────────┬─────────────────────────┬────────────┐
│ HeaderSalt(12B) │ MaskedHeader (11B)           │ Ciphertext (SCL Frames) │ Tag (16B)  │
│  CSPRNG         │ (Epoch|Seq|Flags) XOR Mask   │   variable length       │ AES-GCM    │
└─────────────────┴──────────────────────────────┴─────────────────────────┴────────────┘
HeaderMask (11 B) = SHAKE256("mirage-v2-hp|" || HeaderKey || HeaderSalt)
AAD               = SessionID (16B, implicit!) || HeaderSalt (12B) || PlainHeader (11B)
Nonce (12 B)      = IV_base[0:4] XOR Epoch || Seq (8 B)
```
* **Zero Cleartext Prefix:** два пакета одной сессии (даже с одинаковым plaintext) не имеют общих байтов с первого бита.
* **UDP-маршрутизация без открытого `SessionID`:** в `udp-cps` перед wire-пакетом ставится одноразовый 28-байтный тег `RouteSalt(12B CSPRNG) || (SessionID XOR SHAKE256("mirage-v2-udp-sid|" || PSK || RouteSalt)[:16])`.
* **Anti-Replay:** 512-битное скользящее окно (`SlidingWindow`) по номеру `Seq` на каждую эпоху + QUIC-подобная ретрансмиссия (перешифровка кадров со свежим `Seq`/`Nonce` и новым `HeaderSalt`).

---

## 3. Session Continuity Layer (SCL) и Sub-Threshold Session Splicing (STSS)

### 3.1 Кадры внутри зашифрованной SCL-записи (`pkg/session/frame.go`)
Внутри одного зашифрованного пакета может быть упаковано несколько кадров:

| Тип кадра (`Type`) | Код | Назначение |
| :--- | :---: | :--- |
| `FrameStreamOpen` | `0x01` | Открытие нового TCP-потока (StreamID + target `host:port`) |
| `FrameStreamOpenOK` | `0x02` | Подтверждение открытия потока сервером |
| `FrameStreamData` | `0x03` | Полезная нагрузка TCP-потока (`StreamID`, `Offset`, `Data`) |
| `FrameStreamClose` | `0x04` | Корректное закрытие потока (`FIN` / `RST`) |
| `FrameDatagram` | `0x05` | Нативная передача UDP-дейтаграммы (target + payload) |
| `FrameAck` | `0x06` | Кумулятивный + выборочный SACK по `Seq` для надежности при ротации carrier'ов |
| `FrameChaff` | `0x07` | Игнорируемый мусорный кадр (cover traffic / AnyTLS-style `cmdWaste`) |
| `FrameMorphUpdate` | `0x08` | **Динамическое обновление политики морфинга сервером** (новый padding, бюджет <16 КБ, энтропия) |
| `FrameRekey` | `0x09` | Ротация криптографической эпохи (`Epoch + 1`) |
| `FramePing` / `FramePong` | `0x0A`/`0x0B` | Измерение RTT и проверка живости без фиксированного интервала (рандомизируется) |

### 3.2 Алгоритм Sub-Threshold Ephemeral Carrier Hopping (STSS)
Ключевой механизм защиты от **блокировки на 16 КБ**:
1. Клиент поддерживает пул эфемерных carrier-соединений с настраиваемым параметром `CarrierByteBudget` (по умолчанию случайное число в диапазоне **`[8 500, 13 000]` байт**, строго ниже порога 16 384 байт с учетом HTTP/TLS заголовков!).
2. Как только счетчик переданных + принятых байт на активной несущей $C_i$ достигает 75% бюджета, планировщик асинхронно **прогревает (pre-warm)** новую несущую $C_{i+1}$.
3. При достижении 100% бюджета (или `CarrierMaxRequests` / `CarrierMaxLifetime`), планировщик:
   * переводит отправку следующих зашифрованных SCL-пакетов на $C_{i+1}$;
   * корректно завершает $C_i$ (обычный HTTP `Connection: close` + `TCP FIN`).
4. На приемной стороне слой **SCL Reorder Buffer** собирает пакеты по глобальному `Seq` и `StreamOffset` в строгий порядок.
5. **Результат:** При передаче файла объемом 100 МБ внутреннее TCP-соединение пользователя работает непрерывно, а снаружи ТСПУ видит серию коротких независимых HTTPS/HTTP-сессий по 8–13 КБ, ни одна из которых не пересекает порог 16 КБ!

---

## 4. Keyed Randomized Controlled-Entropy Codec (`pkg/entropy`)

Вдохновлен идеей протокола **Sudoku**, но избавлен от статических таблиц и детерминированной подстановки за счет **двухступенчатого IND-CPA преобразования**:
1. На каждый вызов `Encode` генерируется свежий **8-байтный CSPRNG `IV`**, и полезная нагрузка XOR-маскируется одноразовым потоком `SHAKE256("mirage-v2-iv-stream|" || K_entropy || IV)`. Даже повторное кодирование идентичного буфера дает полностью разные символы с первого байта (максимальный общий префикс между 200 запросами одной сессии ≤ 1 Б).
2. Замаскированный буфер `IV || masked` отображается на **ключезависимую перестановку алфавита** (`SHAKE256(K_entropy)`).

Поддерживаются 4 режима (переключаемых динамически через `MorphPolicy`):
1. **`raw` (0):** нулевой оверхед (используется внутри валидного uTLS 1.3). Энтропия ~7.95 бит/байт.
2. **`ascii-printable` (1):** 16-символьный частотный алфавит латиницы с разделителями. **Энтропия Шеннона: ~4.29 бит/байт** (включая макс. окно 256 Б), 100% printable ASCII.
3. **`json-mimic` (2):** упаковывает закодированный блок в рандомизированную JSON-телеметрию (изменяемые имена `event`, `sdk`, `region`, `seq` и длина чанков 36–64). **Энтропия Шеннона: ~6.04 бит/байт**.
4. **`balanced` (3):** 3-к-4 ключезависимое URL-safe ASCII кодирование (+34% оверхед), 100% printable ASCII, **энтропия ~5.99 бит/байт** по всему потоку и любому 256-байтному окну.

---

## 5. Динамический шейпер (`pkg/shaper`) и адаптивный `AutoCircular` (`pkg/desync`)

### 5.1 Dynamic Anti-TLS-in-TLS Padding (`MorphPolicy`)
Развитие идеи `AnyTLS` (`stop` + `cmdWaste` + `cmdUpdatePaddingScheme`):
* Для первых `EarlyPacketCount` (по умолчанию 6–10) кадров каждой новой несущей шейпер применяет:
  * **Стохастическое разбиение** крупных первых пакетов (например, внутреннего TLS `ClientHello` размером 517 байт) на 2–3 несимметричных чанка;
  * **Дополнение `FrameChaff`** до целевого распределения размеров, характерного для обычных веб-API/статических ресурсов;
  * **Микро-джиттер** (`JitterMinMs..JitterMaxMs`), размывающий корреляцию таймингов.
* Сервер может в любой момент отправить кадр `FrameMorphUpdate`, мгновенно обновив `MorphPolicy` клиента (изменив лимит байт до ротации <16 КБ, режим энтропии, профиль паддинга и интервал ротации).

### 5.2 AutoCircular Strategy Engine
Прямая адаптация идеи `circular` из `zapret-auto.lua`:
* Каждая несущая сообщает телеметрию (`bytesSent`, `bytesRecv`, `rstCount`, `stallAfterBytes`, `rttMs`, `udpDropRate`).
* При срабатывании эвристических триггеров:
  * **Stall around 12–18 KB** → уменьшает `CarrierByteBudget` (например, с 12 КБ до 8 КБ) и форсирует `sub16k-http` / `split-asym`.
  * **High-Entropy / Immediate RST** → переключает `EntropyMode` на `balanced` / `json-mimic` и включает `SplitFirstRecord`.
  * **UDP Blackhole (потери > 40% или таймаут CPS)** → мгновенно переводит трафик с `udp-cps` на `sub16k-http` или `tls-mimic`.
* Пользовательская сессия при всех переключениях **не обрывается**.

---

## 6. Несущие (Carriers) (`pkg/carrier`)

1. **`sub16k-http`**: серия коротких HTTP/1.1 POST/GET запросов с реалистичными заголовками (`User-Agent`, `Accept`, `Cache-Control`, `Cookie` со встроенным `StealthToken`), ротацией URI (`/api/v2/telemetry`, `/cdn/assets/chunk`, `/static/metrics` и т.д.), жестким бюджетом `< 13 КБ` на сокет и поддержкой `SilentMirror`.
2. **`tls-mimic`**: поверх TLS 1.3 с настраиваемым SNI, сплиттингом начальных записей, динамическим Anti-TLS-in-TLS паддингом и прозрачным `SilentMirror` для неавторизованных клиентов.
3. **`udp-cps`**: UDP-носитель в духе AmneziaWG 2.0 с цепочкой приманок **CPS I1–I5** (валидные структуры QUIC Initial / DNS-запрос / STUN Binding Request), динамическим 4-байтным заголовком (из диапазона, производного от `K_entropy`) и случайным префиксом-паддингом.
4. **`split-asym`**: асимметричный транспорт в духе XHTTP `downloadSettings` — uplink идет через один carrier/адрес (например `sub16k-http` на Relay A), а downlink читается с другого carrier'а/адреса (например `tls-mimic` или `sub16k-http` на Relay B), разрывая корреляцию потока на DPI.
