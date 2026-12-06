-- mirage-desync.lua
-- Кооперативный Lua-модуль для bol-van/zapret2 (nfqws2 / winws2 / dvtws2)
-- Интегрирует L3/L4 десинхронизацию DPI (Zapret 2.0) с L5-L7 протоколом MIRAGE v1.
--
-- Архитектура совместной работы:
--   1. Zapret 2.0 ломает stateful L3/L4 инспекцию ТСПУ на первых пакетах каждой
--      эфемерной несущей MIRAGE (TLS ClientHello / HTTP Host / UDP-CPS init).
--   2. Сервер MIRAGE гарантированно контролируется оператором, поэтому использует
--      предсказуемую политику сборки TCP (Linux), безопасную для hostfakesplit/seqovl.
--   3. MIRAGE ограничивает каждый TCP-сокет бюджетом < 13 КБ (STSS), не давая
--      ТСПУ добраться до 16 КБ saturation point.
--
-- Требования: zapret2 с загруженными zapret-lib.lua и zapret-antidpi.lua.

-- Хранилище статистики для адаптивного переключения стратегий (circular-like)
mirage_stats = mirage_stats or {
	connections = 0,
	desync_applied = 0,
	rst_detected = 0,
	strategy_idx = 1
}

-- Вспомогательная проверка: это первый пакет данных исходящего соединения?
local function mirage_is_first_payload(desync)
	if not desync or not desync.dis or not desync.dis.payload then
		return false
	end
	return #desync.dis.payload > 0
end

-- Основная функция кооперативного десинка для TCP-носителей MIRAGE (sub16k-http / tls-mimic)
-- Использование:
--   --lua-desync=mirage_tcp_coop:blob=fake_default_tls:ttl_delta=-1:split_pos=midsld
function mirage_tcp_coop(ctx, desync)
	if not desync.dis.tcp then
		return VERDICT_PASS
	end

	-- Пропускаем уже обработанные повторы в рамках replay-буфера Zapret 2.0
	if replay_drop and replay_drop(desync) then
		return VERDICT_DROP
	end

	-- Инициализация состояния потока в conntrack
	local state = desync.track and desync.track.lua_state
	if state and not state.mirage_init then
		state.mirage_init = true
		state.mirage_bytes = 0
		mirage_stats.connections = mirage_stats.connections + 1
	end

	-- Реагируем на входящие RST (возможно, инъекция ТСПУ) -> сдвигаем индекс стратегии
	if not desync.outgoing then
		if desync.dis.tcp.th_flags and (desync.dis.tcp.th_flags & TH_RST) ~= 0 then
			mirage_stats.rst_detected = mirage_stats.rst_detected + 1
			mirage_stats.strategy_idx = (mirage_stats.strategy_idx % 3) + 1
		end
		return VERDICT_PASS
	end

	-- Отслеживаем объем исходящего потока; для коротких <16KB несущих MIRAGE
	-- десинхронизация нужна только на фазе инициализации (первые 2 КБ)
	local plen = desync.dis.payload and #desync.dis.payload or 0
	if state then
		state.mirage_bytes = (state.mirage_bytes or 0) + plen
		if state.mirage_bytes > 2048 then
			return VERDICT_PASS
		end
	end

	if not mirage_is_first_payload(desync) then
		return VERDICT_PASS
	end

	-- Выбор стратегии на основе текущего индекса (автоматическая ротация при RST):
	--   1: fake (autottl + tcp_ts_up) + multisplit по midsld/method+2
	--   2: hostfakesplit с перекрытием последовательности (seqovl)
	--   3: multidisorder (обратный порядок сегментов)
	local mode = tonumber(desync.arg.mode) or mirage_stats.strategy_idx
	local split_pos = desync.arg.split_pos or (desync.l7payload == "tls_client_hello" and "1,midsld" or "2,host+1")

	if replay_first and replay_first(desync) then
		mirage_stats.desync_applied = mirage_stats.desync_applied + 1

		if mode == 1 and fake and multisplit then
			-- Комбинация: сначала вброс фейка с autottl и tcp_ts_up, затем multisplit
			desync.arg.pos = split_pos
			desync.arg.tcp_ts_up = "1"
			if not desync.arg.ip_autottl then
				desync.arg.ip_autottl = "-1,3-20"
			end
			fake(ctx, desync)
			local v = multisplit(ctx, desync)
			if v == VERDICT_DROP and replay_drop_set then
				replay_drop_set(desync)
			end
			return v
		elseif mode == 2 and hostfakesplit then
			desync.arg.midhost = desync.arg.midhost or "host-2"
			desync.arg.tcp_ts_up = "1"
			if not desync.arg.ip_autottl then
				desync.arg.ip_autottl = "-1,3-20"
			end
			local v = hostfakesplit(ctx, desync)
			if v == VERDICT_DROP and replay_drop_set then
				replay_drop_set(desync)
			end
			return v
		elseif multidisorder then
			desync.arg.pos = split_pos
			local v = multidisorder(ctx, desync)
			if v == VERDICT_DROP and replay_drop_set then
				replay_drop_set(desync)
			end
			return v
		end
	end

	return VERDICT_PASS
end

-- Кооперативный десинк для UDP-CPS носителя MIRAGE:
-- Добавляет серию фейковых пакетов с уменьшенным autottl перед первыми пакетами UDP-сессии,
-- усиливая встроенные CPS-приманки I1-I5 протокола MIRAGE.
function mirage_udp_coop(ctx, desync)
	if not desync.dis.udp or not desync.outgoing then
		return VERDICT_PASS
	end

	local state = desync.track and desync.track.lua_state
	if state and state.mirage_udp_sent and state.mirage_udp_sent >= 3 then
		return VERDICT_PASS
	end
	if state then
		state.mirage_udp_sent = (state.mirage_udp_sent or 0) + 1
	end

	-- Вбрасываем короткоживущий QUIC/DNS фейк с низким TTL, чтобы сбить stateful UDP DPI
	if fake then
		desync.arg.repeats = desync.arg.repeats or "2"
		if not desync.arg.ip_autottl then
			desync.arg.ip_autottl = "-2,3-18"
		end
		fake(ctx, desync)
	end

	return VERDICT_PASS
end
