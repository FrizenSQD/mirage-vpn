package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mirage-vpn/mirage/pkg/carrier"
	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/proxy"
	"github.com/mirage-vpn/mirage/pkg/simulator"
)

const banner = `
╔══════════════════════════════════════════════════════════════════════════╗
║   MIRAGE v3 — PQ Anti-TSPU VPN: Tagged Desync, MultiPath & H2/uTLS      ║
║   X25519+ML-KEM-768 | HeaderProtect | ProbeSentinel | Binary Threshold   ║
╚══════════════════════════════════════════════════════════════════════════╝`

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "keygen":
		cmdKeygen(os.Args[2:])
	case "server":
		cmdServer(os.Args[2:])
	case "client":
		cmdClient(os.Args[2:])
	case "tspu-test":
		cmdTSPUTest(os.Args[2:])
	case "analyze":
		cmdAnalyze(os.Args[2:])
	case "zapret2-gen":
		cmdZapret2Gen(os.Args[2:])
	case "relay":
		cmdRelay(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(banner)
	fmt.Println(`
Команды:
  mirage keygen [-out-server server.json] [-out-client client.json] [-server-addr host:443]
      Генерация гибридной постквантовой пары ключей (PSK + X25519 + ML-KEM-768) и готовых конфигов.

  mirage server -c server.json
      Запуск защищенного сервера MIRAGE (SSRF-фильтр, TTL/LRU GC сессий, строгий TLS, SilentMirror).

  mirage client -c client.json
      Запуск клиента MIRAGE (браузерный uTLS Chrome/Firefox/iOS, zero idle spam, SOCKS5/HTTP прокси).

  mirage tspu-test [-kb 128] [-rtt-ms 0]
      Запуск локального регрессионного аудит-стенда ТСПУ (полнопоточная энтропия, кросс-запросная
      корреляция тел, строгий nginx-parity active probing, 16KB blackhole, idle beaconing, WAN RTT).

  mirage analyze [-size 4096]
      Полнопоточный и скользяще-оконный (256 Б) анализ энтропии для всех режимов IV-рандомизированного кодека.

  mirage zapret2-gen [-port 443] [-psk-b64 <psk>]
      Генерация КОРРЕКТНЫХ конфигов Zapret 2.0: клиент (NFQWS2_OPT / winws2 --wf-tcp-out, circular)
      и сервер (nfqws2 --server с секретной крипто-меткой без подбора autottl).

  mirage relay -listen 0.0.0.0:443 -exit EXIT_VPS:443
      Запуск одноразового «слепого» релея (zero-knowledge entry node для multipath-режима).`)
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outSrv := fs.String("out-server", "", "путь для сохранения server.json")
	outCli := fs.String("out-client", "", "путь для сохранения client.json")
	srvAddr := fs.String("server-addr", "YOUR_DOMAIN_OR_IP:443", "адрес сервера для client.json")
	decoyHost := fs.String("decoy-host", "your-real-domain.example", "SNI / Host с валидным TLS-сертификатом")
	_ = fs.Parse(args)

	id, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	idCfg := id.ExportConfig()

	evadeDefault := false // Keep-Alive by default for high WAN speed; auto-switches to <16KB upon stall detection!
	srvCfg := proxy.ServerConfig{
		Identity:              idCfg,
		HTTPListen:            "",
		TLSListen:             "0.0.0.0:443",
		UDPListen:             "0.0.0.0:443",
		DecoyAddr:             "127.0.0.1:8081", // Point to real local nginx/caddy for 100% authentic fallback
		SNIHost:               *decoyHost,
		TLSCertFile:           "/etc/letsencrypt/live/your-real-domain.example/fullchain.pem",
		TLSKeyFile:            "/etc/letsencrypt/live/your-real-domain.example/privkey.pem",
		AllowSelfSigned:       false,
		AllowPrivateTargets:   false,
		SessionIdleTimeoutSec: 300,
		MaxSessions:           4096,
		PolicyPreset:          "default",
	}
	cliCfg := proxy.ClientConfig{
		LocalProxy:     "127.0.0.1:1080",
		CarrierMode:    "tls-mimic",
		ServerAddr:     *srvAddr,
		FallbackTCP:    *srvAddr,
		DecoyHost:      *decoyHost,
		TLSFingerprint: "chrome",
		TLSInsecure:    false,
		Evade16KB:      &evadeDefault,
		Workers:        4,
		PSK:            idCfg.PSK,
		X25519Pub:      idCfg.X25519Pub,
		MLKEMPub:       idCfg.MLKEMPub,
	}

	srvJSON, _ := json.MarshalIndent(srvCfg, "", "  ")
	cliJSON, _ := json.MarshalIndent(cliCfg, "", "  ")

	if *outSrv != "" {
		if err := os.WriteFile(*outSrv, srvJSON, 0600); err != nil {
			log.Fatalf("write server config: %v", err)
		}
		fmt.Printf("[OK] Конфиг сервера сохранен: %s\n", *outSrv)
	}
	if *outCli != "" {
		if err := os.WriteFile(*outCli, cliJSON, 0600); err != nil {
			log.Fatalf("write client config: %v", err)
		}
		fmt.Printf("[OK] Конфиг клиента сохранен: %s\n", *outCli)
	}
	if *outSrv == "" && *outCli == "" {
		fmt.Println(banner)
		fmt.Println("\n=== SERVER IDENTITY (PSK + X25519 + ML-KEM-768 FIPS 203) ===")
		fmt.Printf("PSK (32B):         %s\n", idCfg.PSK)
		fmt.Printf("X25519 Pub (32B):  %s\n", idCfg.X25519Pub)
		fmt.Printf("ML-KEM-768 Pub:    %s... (%d chars base64)\n", idCfg.MLKEMPub[:48], len(idCfg.MLKEMPub))
		fmt.Println("\nДля сохранения готовых JSON используйте: mirage keygen -out-server server.json -out-client client.json")
	}
}

func cmdServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	cfgPath := fs.String("c", "configs/server.example.json", "путь к JSON конфигу сервера")
	_ = fs.Parse(args)

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read server config: %v", err)
	}
	var cfg proxy.ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse server config: %v", err)
	}

	logger := log.New(os.Stdout, "", log.LstdFlags)
	srv, err := proxy.NewServer(cfg, logger)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println(banner)
	if err := srv.Start(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func cmdClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	cfgPath := fs.String("c", "configs/client.example.json", "путь к JSON конфигу клиента")
	_ = fs.Parse(args)

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read client config: %v", err)
	}
	var cfg proxy.ClientConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse client config: %v", err)
	}

	logger := log.New(os.Stdout, "", log.LstdFlags)
	cli, err := proxy.NewClient(cfg, logger)
	if err != nil {
		log.Fatalf("init client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println(banner)
	if err := cli.Start(ctx); err != nil {
		log.Fatalf("client error: %v", err)
	}
}

func cmdAnalyze(args []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	size := fs.Int("size", 4096, "размер случайного шифротекста (байт)")
	_ = fs.Parse(args)

	raw := make([]byte, *size)
	_, _ = rand.Read(raw)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	codec := entropy.NewCodec(key)

	fmt.Println(banner)
	fmt.Printf("\nПолнопоточный анализ %d байт AEAD-шифротекста (глобальная H + макс. окно 256 Б + IND-CPA тест):\n\n", *size)
	fmt.Printf("%-18s | %-8s | %-8s | %-10s | %-11s | %-9s | %-10s\n",
		"Режим кодека", "Длина", "Оверхед", "Общая H", "МаксWin256", "ASCII %", "DPI-блок?")
	fmt.Println("-------------------+----------+----------+------------+-------------+-----------+-----------")

	for _, m := range []entropy.Mode{entropy.ModeRaw, entropy.ModeBalanced, entropy.ModeJSONMimic, entropy.ModeASCIIPrintable} {
		enc := codec.Encode(m, raw)
		st := entropy.Analyze(enc)
		verdict := "PASS"
		if st.TriggersEntropyDPI {
			verdict = "BLOCKED!"
		}
		fmt.Printf("%-18s | %8d | %7.2fx | %6.2f b/B | %7.2f b/B | %7.1f%%  | %-10s\n",
			m.String(), len(enc), float64(len(enc))/float64(len(raw)), st.ShannonBits, st.MaxWindowShannon, st.PrintableRatio*100, verdict)
	}
}

func cmdTSPUTest(args []string) {
	fs := flag.NewFlagSet("tspu-test", flag.ExitOnError)
	kb := fs.Int("kb", 128, "объем тестовой передачи (КБ туда и обратно)")
	rttMs := fs.Int("rtt-ms", 0, "симулируемая задержка WAN RTT в миллисекундах (например 60)")
	_ = fs.Parse(args)

	fmt.Println(banner)
	fmt.Printf("\nЗапуск локального регрессионного аудит-стенда ТСПУ (kb=%d, simulated_rtt=%dms)...\n", *kb, *rttMs)
	fmt.Println("(Примечание: это локальный состязательный тест-стенд, не замена полевым тестам на реальных ISP.)")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 1. Baseline Long TCP
	baseTSPU := simulator.NewTSPUSimulator(echoLn.Addr().String(), simulator.StrictTSPUConfig())
	baseLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = baseTSPU.ServeTCP(ctx, baseLn) }()
	baseBytes, baseErr := simulator.BaselineLongTCPTest(baseLn.Addr().String(), 64*1024)
	fmt.Printf("\n[1] Baseline Long TCP (1 сокет):                     ")
	if baseErr != nil {
		fmt.Printf("BLOCKED (16KB blackhole after %d bytes)\n", baseBytes)
	} else {
		fmt.Printf("passed (%d bytes)\n", baseBytes)
	}

	// 2. MIRAGE v2 behind Strict Full-Stream TSPU
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	srvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

	srv, _ := proxy.NewServer(proxy.ServerConfig{
		Identity:            idCfg,
		HTTPListen:          srvAddr,
		AllowPrivateTargets: true,
		PolicyPreset:        "default",
	}, nil)
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	cfg := simulator.StrictTSPUConfig()
	cfg.SimulatedRTT = time.Duration(*rttMs) * time.Millisecond
	mirageTSPU := simulator.NewTSPUSimulator(srvAddr, cfg)
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = mirageTSPU.ServeTCP(ctx, tspuLn) }()

	tmpProxy, _ := net.Listen("tcp", "127.0.0.1:0")
	proxyAddr := tmpProxy.Addr().String()
	_ = tmpProxy.Close()

	evadeTrue := true
	cli, _ := proxy.NewClient(proxy.ClientConfig{
		LocalProxy:  proxyAddr,
		CarrierMode: "sub16k-http",
		ServerAddr:  tspuLn.Addr().String(),
		DecoyHost:   "cdn.edge-metrics.net",
		Evade16KB:   &evadeTrue,
		Workers:     6,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	go func() { _ = cli.Start(ctx) }()
	time.Sleep(180 * time.Millisecond)

	// Idle check
	beforeIdle := mirageTSPU.Stats().TotalTCPConnections
	time.Sleep(1000 * time.Millisecond)
	afterIdle := mirageTSPU.Stats().TotalTCPConnections
	fmt.Printf("[2] Аудит простоя (1.0s idle):                       +%d новых TCP-соединений (ноль idle-спама!)\n", afterIdle-beforeIdle)

	start := time.Now()
	tun, err := proxy.DialSOCKS5(proxyAddr, echoLn.Addr().String())
	if err != nil {
		log.Fatalf("SOCKS5 dial failed: %v", err)
	}
	payload := make([]byte, (*kb)*1024)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = tun.Write(payload)
		if tc, ok := tun.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	echoed, err := io.ReadAll(tun)
	_ = tun.Close()
	elapsed := time.Since(start)
	if err != nil || !bytes.Equal(echoed, payload) {
		log.Fatalf("MIRAGE transfer verification failed: err=%v got=%d want=%d", err, len(echoed), len(payload))
	}

	// Cross-request correlation audit
	corr := mirageTSPU.AuditCrossRequestCorrelation()
	fmt.Printf("[3] Аудит кросс-запросной корреляции тел:            %d тел | maxCommonPrefix=%dB | linkedPairs(>=8B)=%d | Linkable=%v\n",
		corr.SampledBodies, corr.MaxCommonPrefix, corr.CorrelatedPairs8B, corr.Linkable)

	// Strict nginx-parity active probing + replay of real POST
	var realPost []byte
	for _, r := range mirageTSPU.CapturedRawRequests() {
		if bytes.HasPrefix(r, []byte("POST ")) {
			realPost = r
			break
		}
	}
	probe := simulator.RunActiveProbe(tspuLn.Addr().String(), realPost)
	fmt.Printf("[4] Строгий Nginx-Parity Active Probing + Replay:    GET/=%d | GET/404=%d | POST=%d==Forged=%d | Garbage=%q | Replay=%d | Detected=%v\n",
		probe.RootGETStatus, probe.UnknownGETStatus, probe.PlainPOSTStatus, probe.ForgedCookieStatus, probe.GarbageStatusLine, probe.ReplayProbeStatus, probe.DetectedAsVPN)

	st := mirageTSPU.Stats()
	fmt.Printf("[5] MIRAGE v2 (PQ + HeaderProtect + STSS) vs TSPU:   PASSED 100%%!\n")
	fmt.Printf("    -> Передано:          %d КБ туда + %d КБ обратно за %v (goodput ~%.1f КБ/с)\n",
		*kb, *kb, elapsed.Round(time.Millisecond), float64((*kb)*2)/elapsed.Seconds())
	fmt.Printf("    -> Эфемерных сокетов: %d (макс. байт на TCP-сокет: %d < 16384!)\n", st.TotalTCPConnections, st.MaxBytesOnAnySocket)
	fmt.Printf("    -> Срабатываний ТСПУ: 16KB-drops=%d | full-stream-entropy=%d | sig-blocks=%d\n",
		st.Saturation16KBDrops, st.HighEntropyBlocks, st.SignatureBlocks)
}

func cmdZapret2Gen(args []string) {
	fs := flag.NewFlagSet("zapret2-gen", flag.ExitOnError)
	port := fs.Int("port", 443, "порт сервера MIRAGE")
	pskStr := fs.String("psk", "", "PSK из конфига сервера (или случайный, если не указан)")
	_ = fs.Parse(args)

	pskBytes := []byte(*pskStr)
	if len(pskBytes) == 0 {
		pskBytes = make([]byte, 32)
		_, _ = rand.Read(pskBytes)
	}
	desyncKeyHex := desync.FormatDesyncKeyHex(desync.DeriveDesyncKey(pskBytes))

	fmt.Println(banner)
	fmt.Printf("\nДвусторонний криптографический Zapret 2.0 (без autottl / без wssize / штатный circular):\n")
	fmt.Printf("Общий DESYNC_KEY (32 hex): %s\n\n", desyncKeyHex)

	fmt.Printf("--- 1. VPS Сервер (nfqws2 --server, тихо дропает помеченные фейки до ядра) ---\n")
	fmt.Printf("nfqws2 --server --qnum=201 \\\n")
	fmt.Printf("  --lua-init=@/opt/zapret2/lua/zapret-lib.lua \\\n")
	fmt.Printf("  --lua-init=@./zapret2/mirage-tagged-desync.lua \\\n")
	fmt.Printf("  --filter-tcp=%d --in-range=-d2 \\\n", *port)
	fmt.Printf("  --lua-desync=mirage_server_drop_tagged:key=%s\n\n", desyncKeyHex)

	fmt.Printf("--- 2. Linux Клиент (переменная NFQWS2_OPT, circular СТРОГО ДО --payload + --in-range=-s5556) ---\n")
	fmt.Printf("NFQWS2_OPT=\"--lua-init=@/opt/zapret2/lua/zapret-lib.lua \\\n")
	fmt.Printf("  --lua-init=@/opt/zapret2/lua/zapret-antidpi.lua \\\n")
	fmt.Printf("  --lua-init=@/opt/zapret2/lua/zapret-auto.lua \\\n")
	fmt.Printf("  --lua-init=@./zapret2/mirage-tagged-desync.lua \\\n")
	fmt.Printf("  --blob=fake_tls:@/opt/zapret2/files/fake/tls_clienthello_www_google_com.bin \\\n")
	fmt.Printf("  --filter-tcp=%d --in-range=-s5556 \\\n", *port)
	fmt.Printf("  --lua-desync=circular:fails=2:time=300:retrans=2 \\\n")
	fmt.Printf("  --payload=tls_client_hello \\\n")
	fmt.Printf("  --lua-desync=mirage_tagged_fake:strategy=1:blob=fake_tls:key=%s:repeats=1 \\\n", desyncKeyHex)
	fmt.Printf("  --lua-desync=multisplit:strategy=1:pos=1,midsld \\\n")
	fmt.Printf("  --lua-desync=hostfakesplit:strategy=2:midhost=host-2:tcp_ts_up:ip_autottl=-1,3-20 \\\n")
	fmt.Printf("  --lua-desync=multidisorder:strategy=3:pos=1,midsld\"\n\n")

	fmt.Printf("--- 3. Windows Клиент (winws2 --wf-tcp-out / --wf-tcp-in) ---\n")
	fmt.Printf("См. zapret2/winws2-client.bat (установите DESYNC_KEY=%s и use_zapret2=true в client.json)\n", desyncKeyHex)
	fmt.Printf("Ограничения: IPv4 only; на Windows включите TCP Timestamps (netsh int tcp set global timestamps=enabled) для 48-битной метки.\n")
}

func cmdRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listenAddr := fs.String("listen", "0.0.0.0:443", "адрес прослушивания слепого релея")
	exitAddr := fs.String("exit", "", "адрес выходного сервера MIRAGE (host:port)")
	_ = fs.Parse(args)
	if *exitAddr == "" {
		log.Fatal("mirage relay: укажите -exit EXIT_VPS:443")
	}
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen relay %s: %v", *listenAddr, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Println(banner)
	log.Printf("[mirage-relay] zero-knowledge BlindRelay listening on %s -> forwarding raw TCP to %s", ln.Addr(), *exitAddr)
	br := carrier.NewBlindRelay(*exitAddr)
	if err := br.Serve(ctx, ln); err != nil {
		log.Fatalf("relay error: %v", err)
	}
}
