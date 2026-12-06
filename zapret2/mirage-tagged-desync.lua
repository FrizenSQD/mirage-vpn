-- mirage-tagged-desync.lua
-- Двусторонний криптографический десинк для bol-van/zapret2 (клиент nfqws2/winws2 + сервер nfqws2 --server).
--
-- Главная идея (решает проблему подбора autottl / badsum / md5sig):
--   1. Клиент (mirage_tagged_fake) отправляет фейковый пакет с НОРМАЛЬНЫМ TTL и ВАЛИДНОЙ контрольной суммой
--      (для DPI пакет неотличим от настоящего), но записывает NAT-инвариантную криптографическую метку
--      в IPv4 ip_id (16 бит) и, если присутствует опция TCP Timestamp (kind=8), в TSval (32 бита).
--      Хэшируются только NAT/CGNAT-инвариантные поля: (key, th_dport, th_seq, th_ack, time_bucket_60s).
--   2. Сервер MIRAGE на VPS запускает `nfqws2 --server` с функцией `mirage_server_drop_tagged`, которая
--      проверяет метку на первых пакетах потока (--in-range=-d2) ДО попадания в TCP-стек ядра Linux
--      и тихо отбрасывает фейк (VERDICT_DROP).
--   3. Ротация стратегий на клиенте выполняется ШТАТНЫМ оркестратором `circular` из `zapret-auto.lua`
--      (с раздельным состоянием по хостам и детектором standard_failure_detector), а НЕ самописным счетчиком!
--   4. `wssize` намеренно НЕ используется (MIRAGE работает на TLS 1.3; wssize только режет скорость).
--
-- Совместимость: Lua 5.3 / 5.4 (нативные 32-битные операции) и LuaJIT (модуль `bit`).

local band, bxor, lshift, rshift
if bit then
	band, bxor, lshift, rshift = bit.band, bit.bxor, bit.lshift, bit.rshift
else
	band = function(a, b) return a & b end
	bxor = function(a, b) return a ~ b end
	lshift = function(a, n) return (a << n) & 0xFFFFFFFF end
	rshift = function(a, n) return (a & 0xFFFFFFFF) >> n end
end

local function u32(x)
	return band(x, 0xFFFFFFFF)
end

local function rotl32(v, n)
	v = u32(v)
	return u32(lshift(v, n) + rshift(v, 32 - n))
end

local function parse_hex_key(hexstr)
	if not hexstr or #hexstr < 32 then
		return { 0x6d697261, 0x67657633, 0x74616767, 0x65646473 }
	end
	return {
		tonumber(hexstr:sub(1, 8), 16) or 0,
		tonumber(hexstr:sub(9, 16), 16) or 0,
		tonumber(hexstr:sub(17, 24), 16) or 0,
		tonumber(hexstr:sub(25, 32), 16) or 0
	}
end

-- Побитово идентично Go-функции pkg/desync.ComputeTaggedFakeMarks!
local function compute_tagged_marks(key, dport, seq, ack, bucket)
	local s0 = bxor(key[1], u32(dport * 0x9e3779b1))
	local s1 = bxor(key[2], u32(seq))
	local s2 = bxor(key[3], u32(ack))
	local s3 = bxor(key[4], u32(bucket))

	for i = 0, 7 do
		s0 = u32(s0 + s1); s3 = rotl32(bxor(s3, s0), 16)
		s2 = u32(s2 + s3); s1 = rotl32(bxor(s1, s2), 12)
		s0 = u32(s0 + s1); s3 = rotl32(bxor(s3, s0), 8)
		s2 = u32(s2 + s3); s1 = rotl32(bxor(s1, s2), 7)
		s0 = bxor(s0, key[(i % 4) + 1])
		s2 = u32(s2 + 0x7f4a7c15)
	end

	local ip_id = band(bxor(s0, s1), 0xFFFF)
	local ts_val = u32(bxor(s2, s3))
	return ip_id, ts_val
end

local function read_be32(s, pos)
	local b1, b2, b3, b4 = s:byte(pos, pos + 3)
	if not b4 then return nil end
	return ((b1 * 256 + b2) * 256 + b3) * 256 + b4
end

local function write_be32(v)
	v = u32(v)
	return string.char(
		band(rshift(v, 24), 0xFF),
		band(rshift(v, 16), 0xFF),
		band(rshift(v, 8), 0xFF),
		band(v, 0xFF)
	)
end

-- Находит и опционально патчит TSval в TCP-опции Timestamp (kind=8, data=8 байт: TSval(4B)||TSecr(4B)).
local function find_or_patch_tcp_ts(tcp_dis, new_tsval)
	if not tcp_dis or not tcp_dis.options then
		return false, 0
	end
	for _, opt in ipairs(tcp_dis.options) do
		if opt.kind == 8 and opt.data and #opt.data >= 8 then
			local cur = read_be32(opt.data, 1)
			if new_tsval then
				opt.data = write_be32(new_tsval) .. opt.data:sub(5)
			end
			return true, cur or 0
		end
	end
	return false, 0
end

-- КЛИЕНТСКАЯ ФУНКЦИЯ (используется внутри стратегии `circular` в nfqws2 / winws2):
-- Отправляет фейковый пакет с НОРМАЛЬНЫМ TTL и валидной контрольной суммой, помеченный секретным тегом!
-- Важно: клиентский MIRAGE в режиме `use_zapret2=true` НЕ режет ClientHello сам, отдавая его полностью в nfqws2.
-- Пример:
--   --lua-desync=mirage_tagged_fake:blob=fake_tls:key=<32-hex>:repeats=1
function mirage_tagged_fake(ctx, desync)
	if not desync.dis.tcp or not desync.dis.ip then
		return VERDICT_PASS
	end
	if not desync.outgoing then
		return VERDICT_PASS
	end
	if not desync.dis.payload or #desync.dis.payload == 0 then
		return VERDICT_PASS
	end
	if replay_drop and replay_drop(desync) then
		return VERDICT_DROP
	end
	if replay_first and not replay_first(desync) then
		return VERDICT_PASS
	end

	local key = parse_hex_key(desync.arg.key)
	local blob = blob_or_def and blob_or_def(desync, desync.arg.blob, "fake_default_tls") or nil
	if not blob or #blob == 0 then
		return VERDICT_PASS
	end

	local bucket = math.floor(os.time() / 60)
	local dport = desync.dis.tcp.th_dport or 443
	local seq = desync.dis.tcp.th_seq or 0
	local ack = desync.dis.tcp.th_ack or 0
	local mark_id, mark_ts = compute_tagged_marks(key, dport, seq, ack, bucket)

	local repeats = tonumber(desync.arg.repeats) or 1
	for _ = 1, repeats do
		local dis = deepcopy(desync.dis)
		dis.payload = blob
		-- НОРМАЛЬНЫЙ TTL, НОРМАЛЬНАЯ контрольная сумма — только секретная крипто-метка в ip_id и TSval!
		dis.ip.ip_id = mark_id
		find_or_patch_tcp_ts(dis.tcp, mark_ts)
		if rawsend_dissect then
			rawsend_dissect(dis, rawsend_opts_base and rawsend_opts_base(desync) or {})
		end
	end

	-- Пропускаем оригинальный пакет дальше по цепочке (например, в multisplit/hostfakesplit)
	return VERDICT_PASS
end

-- СЕРВЕРНАЯ ФУНКЦИЯ (запускается на VPS через `nfqws2 --server`):
-- Перехватывает входящие пакеты с данными на начале потока (--in-range=-d2) и тихо выкидывает (VERDICT_DROP)
-- фейки с валидной криптографической меткой до того, как они попадут в TCP-стек ядра Linux.
-- Пример:
--   nfqws2 --server --qnum=201 --filter-tcp=443 --in-range=-d2 \
--     --lua-init=@zapret-lib.lua --lua-init=@mirage-tagged-desync.lua \
--     --lua-desync=mirage_server_drop_tagged:key=<32-hex>
function mirage_server_drop_tagged(ctx, desync)
	if not desync.dis.tcp or not desync.dis.ip then
		return VERDICT_PASS
	end
	-- На сервере (nfqws2 --server) входящие от клиента пакеты имеют desync.outgoing == false
	if desync.outgoing then
		return VERDICT_PASS
	end
	if not desync.dis.payload or #desync.dis.payload == 0 then
		return VERDICT_PASS
	end

	local key = parse_hex_key(desync.arg.key)
	local dport = desync.dis.tcp.th_dport or 443
	local seq = desync.dis.tcp.th_seq or 0
	local ack = desync.dis.tcp.th_ack or 0
	local pkt_id = desync.dis.ip.ip_id or -1
	local has_ts, pkt_ts = find_or_patch_tcp_ts(desync.dis.tcp, nil)

	local base_bucket = math.floor(os.time() / 60)
	for delta = -1, 1 do
		local exp_id, exp_ts = compute_tagged_marks(key, dport, seq, ack, base_bucket + delta)
		if pkt_id == exp_id and (not has_ts or pkt_ts == exp_ts) then
			-- Точное совпадение секретной метки (вероятность случайного совпадения с TS: 1 / 2^48).
			-- Тихо удаляем фейк до попадания в TCP-стек ядра Linux!
			return VERDICT_DROP
		end
	end

	return VERDICT_PASS
end
