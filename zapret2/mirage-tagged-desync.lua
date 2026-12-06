-- mirage-tagged-desync.lua (v3.1)
-- Двусторонний криптографический десинк для bol-van/zapret2 (клиент nfqws2/winws2 + сервер nfqws2 --server).
--
-- Криптография:
--   Использует ТОЛЬКО стандартный встроенный C-примитив zapret2 `hkdf("sha256", salt, key, info, 6)`
--   (RFC 5869 HKDF-SHA256, побитово идентично Go `pkg/desync.ComputeTaggedFakeMarks`).
--   Временное окно убрано: (th_seq, th_ack) уникальны для каждого TCP-соединения, поэтому рассинхронизация
--   часов между клиентом и сервером никогда не сломает проверку!
--
-- ЧЕСТНЫЕ ОГРАНИЧЕНИЯ (прочитайте перед использованием):
--   1. Работает только на IPv4 (в IPv6 нет поля ip_id; на IPv6 функция пропустит пакет, и сработает multisplit).
--   2. В Windows TCP Timestamps выключены по умолчанию -> метка сокращается до 16 бит ip_id (~1 ложный дроп
--      на 65 536 первых пакетов при --in-range=-d1). Для полной 48-битной метки (шанс коллизии 1 / 2^48)
--      включите TCP Timestamps: `netsh int tcp set global timestamps=enabled`.
--   3. Если NAT или промежуточный middlebox переписывает IP ID или TCP seq, фейк дойдет до TCP-стека сервера.
--   4. Скачок ip_id/TSval относительно последовательности обычных пакетов теоретически заметен для
--      глубокого эвристического анализа — это компромисс вместо еще более хрупкого подбора `autottl`.

local TAGGED_FAKE_SALT = "mirage-v3-tagged-fake"

local function hex_to_bytes(hexstr)
	if not hexstr or #hexstr < 32 then
		return nil
	end
	local out = {}
	for i = 1, 31, 2 do
		local b = tonumber(hexstr:sub(i, i + 1), 16)
		if not b then return nil end
		out[#out + 1] = string.char(b)
	end
	return table.concat(out)
end

local function write_be16(v)
	v = v % 65536
	return string.char(math.floor(v / 256), v % 256)
end

local function write_be32(v)
	v = v % 4294967296
	local b1 = math.floor(v / 16777216) % 256
	local b2 = math.floor(v / 65536) % 256
	local b3 = math.floor(v / 256) % 256
	local b4 = v % 256
	return string.char(b1, b2, b3, b4)
end

local function read_be16(s, pos)
	local b1, b2 = s:byte(pos, pos + 1)
	if not b2 then return nil end
	return b1 * 256 + b2
end

local function read_be32(s, pos)
	local b1, b2, b3, b4 = s:byte(pos, pos + 3)
	if not b4 then return nil end
	return ((b1 * 256 + b2) * 256 + b3) * 256 + b4
end

-- Вычисляет 16-битный ip_id и 32-битный ts_val через встроенный в zapret2 RFC 5869 `hkdf("sha256", ...)`.
-- Привязки к часам нет: (dport, seq, ack) уже уникальны для соединения.
local function compute_tagged_marks(key_bytes, dport, seq, ack)
	if not hkdf then
		return nil, nil
	end
	local info = write_be16(dport) .. write_be32(seq) .. write_be32(ack)
	local okm = hkdf("sha256", TAGGED_FAKE_SALT, key_bytes, info, 6)
	if not okm or #okm < 6 then
		return nil, nil
	end
	return read_be16(okm, 1), read_be32(okm, 3)
end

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

-- КЛИЕНТСКАЯ ФУНКЦИЯ (используется ПОСЛЕ `--payload=tls_client_hello`, тогда как `circular` стоит ДО `--payload`!):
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

	local key_bytes = hex_to_bytes(desync.arg.key)
	if not key_bytes then
		return VERDICT_PASS
	end
	local blob = blob_or_def and blob_or_def(desync, desync.arg.blob, "fake_default_tls") or nil
	if not blob or #blob == 0 then
		return VERDICT_PASS
	end

	local dport = desync.dis.tcp.th_dport or 443
	local seq = desync.dis.tcp.th_seq or 0
	local ack = desync.dis.tcp.th_ack or 0
	local mark_id, mark_ts = compute_tagged_marks(key_bytes, dport, seq, ack)
	if not mark_id then
		return VERDICT_PASS
	end

	local repeats = tonumber(desync.arg.repeats) or 1
	for _ = 1, repeats do
		local dis = deepcopy(desync.dis)
		dis.payload = blob
		-- Нормальный TTL и валидная контрольная сумма; метка HKDF-SHA256 в ip_id и TSval.
		dis.ip.ip_id = mark_id
		find_or_patch_tcp_ts(dis.tcp, mark_ts)
		if rawsend_dissect then
			rawsend_dissect(dis, rawsend_opts_base and rawsend_opts_base(desync) or {})
		end
	end

	return VERDICT_PASS
end

-- СЕРВЕРНАЯ ФУНКЦИЯ (запускается на VPS через `nfqws2 --server` с `--in-range=-d1`):
-- Проверяет HKDF-SHA256 метку на первом пакете данных соединения ДО попадания в TCP-стек Linux
-- и тихо отбрасывает помеченный фейк (VERDICT_DROP).
function mirage_server_drop_tagged(ctx, desync)
	if not desync.dis.tcp or not desync.dis.ip then
		return VERDICT_PASS
	end
	if desync.outgoing then
		return VERDICT_PASS
	end
	if not desync.dis.payload or #desync.dis.payload == 0 then
		return VERDICT_PASS
	end

	local key_bytes = hex_to_bytes(desync.arg.key)
	if not key_bytes then
		return VERDICT_PASS
	end

	local dport = desync.dis.tcp.th_dport or 443
	local seq = desync.dis.tcp.th_seq or 0
	local ack = desync.dis.tcp.th_ack or 0
	local pkt_id = desync.dis.ip.ip_id or -1
	local has_ts, pkt_ts = find_or_patch_tcp_ts(desync.dis.tcp, nil)

	local exp_id, exp_ts = compute_tagged_marks(key_bytes, dport, seq, ack)
	if exp_id and pkt_id == exp_id and (not has_ts or pkt_ts == exp_ts) then
		return VERDICT_DROP
	end

	return VERDICT_PASS
end
