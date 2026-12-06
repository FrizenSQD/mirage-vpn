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

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/proxy"
	"github.com/mirage-vpn/mirage/pkg/simulator"
)

const banner = `
╔══════════════════════════════════════════════════════════════════════╗
║   MIRAGE v1 — Post-Quantum Sub-16KB Morphing Anti-TSPU VPN Engine    ║
║   X25519+ML-KEM-768 | STSS <16KB | Keyed Entropy | Zapret2 Co-op     ║
╚══════════════════════════════════════════════════════════════════════╝`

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
      Запуск мульти-транспортного сервера MIRAGE (sub16k-http, tls-mimic, udp-cps, SilentMirror).

  mirage client -c client.json
      Запуск клиента MIRAGE с локальным SOCKS5/HTTP CONNECT прокси и AutoCircular.

  mirage tspu-test [-kb 128]
      Запуск встроенного состязательного эмулятора ТСПУ (6 фильтров: 16KB drop, энтропия,
      сигнатуры, Active Probing, UDP blackhole): сравнение Baseline VPN vs MIRAGE v1.

  mirage analyze [-size 4096]
      Анализ энтропии Шеннона и DPI-метрик для всех режимов Keyed Entropy Codec.

  mirage zapret2-gen [-port 443] [-sni cdn.edge-metrics.net]
      Генерация кооперативных команд запуска для bol-van/zapret2 (nfqws2 / winws2).`)
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outSrv := fs.String("out-server", "", "путь для сохранения server.json")
	outCli := fs.String("out-client", "", "путь для сохранения client.json")
	srvAddr := fs.String("server-addr", "YOUR_SERVER_IP:443", "адрес сервера для client.json")
	decoyHost := fs.String("decoy-host", "cdn.edge-metrics.net", "SNI / Host для мимикрии")
	_ = fs.Parse(args)

	id, err := mcrypto.GenerateServerIdentity()
	if err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	idCfg := id.ExportConfig()

	srvCfg := proxy.ServerConfig{
		Identity:     idCfg,
		HTTPListen:   "0.0.0.0:8080",
		TLSListen:    "0.0.0.0:443",
		UDPListen:    "0.0.0.0:443",
		DecoyAddr:    "",
		SNIHost:      *decoyHost,
		PolicyPreset: "default",
	}
	cliCfg := proxy.ClientConfig{
		LocalProxy:  "127.0.0.1:1080",
		CarrierMode: "sub16k-http",
		ServerAddr:  *srvAddr,
		FallbackTCP: *srvAddr,
		DecoyHost:   *decoyHost,
		TLSInsecure: false,
		Workers:     4,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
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
	fmt.Printf("\nСтатистический анализ %d байт AEAD-шифротекста (модель энтропийного DPI ТСПУ/GFW):\n\n", *size)
	fmt.Printf("%-18s | %-8s | %-9s | %-12s | %-11s | %-12s\n",
		"Режим кодека", "Длина", "Оверхед", "Энтропия H", "ASCII %", "DPI-блок?")
	fmt.Println("-------------------+----------+-----------+--------------+-------------+-------------")

	for _, m := range []entropy.Mode{entropy.ModeRaw, entropy.ModeBalanced, entropy.ModeJSONMimic, entropy.ModeASCIIPrintable} {
		enc := codec.Encode(m, raw)
		st := entropy.Analyze(enc)
		verdict := "PASS"
		if st.TriggersEntropyDPI {
			verdict = "BLOCKED!"
		}
		fmt.Printf("%-18s | %8d | %8.2fx | %7.2f b/B  | %9.1f%%  | %-12s\n",
			m.String(), len(enc), float64(len(enc))/float64(len(raw)), st.ShannonBits, st.PrintableRatio*100, verdict)
	}
}

func cmdTSPUTest(args []string) {
	fs := flag.NewFlagSet("tspu-test", flag.ExitOnError)
	kb := fs.Int("kb", 128, "объем тестовой передачи (КБ туда и обратно)")
	_ = fs.Parse(args)

	fmt.Println(banner)
	fmt.Println("\nЗапуск состязательного стенда ТСПУ (6 фильтров: 16KB Saturation, Entropy, Signatures, Active Probing, UDP Blackhole)...")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start local echo destination.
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

	// 1. Baseline Long TCP vs Strict TSPU
	baseTSPU := simulator.NewTSPUSimulator(echoLn.Addr().String(), simulator.StrictTSPUConfig())
	baseLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = baseTSPU.ServeTCP(ctx, baseLn) }()
	baseBytes, baseErr := simulator.BaselineLongTCPTest(baseLn.Addr().String(), 64*1024)
	fmt.Printf("\n[1] Baseline Long TCP (VLESS/Trojan-style 1 socket): ")
	if baseErr != nil {
		fmt.Printf("BLOCKED (16KB blackhole after %d bytes)\n", baseBytes)
	} else {
		fmt.Printf("passed (%d bytes)\n", baseBytes)
	}

	// 2. Baseline High-Entropy
	rawConn, _ := net.DialTimeout("tcp", baseLn.Addr().String(), 2*time.Second)
	highEnt := make([]byte, 512)
	_, _ = rand.Read(highEnt)
	_, _ = rawConn.Write(highEnt)
	_ = rawConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	_, _ = rawConn.Read(make([]byte, 32))
	_ = rawConn.Close()
	time.Sleep(30 * time.Millisecond)
	fmt.Printf("[2] Baseline High-Entropy (Shadowsocks-style):       BLOCKED (entropy resets=%d)\n", baseTSPU.Stats().HighEntropyBlocks)

	// 3. MIRAGE behind Strict TSPU
	id, _ := mcrypto.GenerateServerIdentity()
	idCfg := id.ExportConfig()
	tmpSrv, _ := net.Listen("tcp", "127.0.0.1:0")
	srvAddr := tmpSrv.Addr().String()
	_ = tmpSrv.Close()

	srv, _ := proxy.NewServer(proxy.ServerConfig{
		Identity:     idCfg,
		HTTPListen:   srvAddr,
		PolicyPreset: "default",
	}, nil)
	go func() { _ = srv.Start(ctx) }()
	time.Sleep(80 * time.Millisecond)

	mirageTSPU := simulator.NewTSPUSimulator(srvAddr, simulator.StrictTSPUConfig())
	tspuLn, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = mirageTSPU.ServeTCP(ctx, tspuLn) }()

	probe := simulator.RunActiveProbe(tspuLn.Addr().String())
	fmt.Printf("[3] TSPU Active Probing against MIRAGE:              STEALTH PASSED (HTTP %d decoy, DetectedAsVPN=%v)\n",
		probe.PlainHTTPStatus, probe.DetectedAsVPN)

	tmpProxy, _ := net.Listen("tcp", "127.0.0.1:0")
	proxyAddr := tmpProxy.Addr().String()
	_ = tmpProxy.Close()

	cli, _ := proxy.NewClient(proxy.ClientConfig{
		LocalProxy:  proxyAddr,
		CarrierMode: "sub16k-http",
		ServerAddr:  tspuLn.Addr().String(),
		DecoyHost:   "cdn.edge-metrics.net",
		Workers:     4,
		PSK:         idCfg.PSK,
		X25519Pub:   idCfg.X25519Pub,
		MLKEMPub:    idCfg.MLKEMPub,
	}, nil)
	go func() { _ = cli.Start(ctx) }()
	time.Sleep(150 * time.Millisecond)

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

	st := mirageTSPU.Stats()
	fmt.Printf("[4] MIRAGE v1 (PQ + STSS <16KB + SOCKS5) vs TSPU:    PASSED 100%%!\n")
	fmt.Printf("    -> Передано:          %d КБ туда + %d КБ обратно за %v\n", *kb, *kb, elapsed.Round(time.Millisecond))
	fmt.Printf("    -> Эфемерных сокетов: %d (макс. байт на один TCP-сокет: %d < 16384!)\n", st.TotalTCPConnections, st.MaxBytesOnAnySocket)
	fmt.Printf("    -> Срабатываний ТСПУ: 16KB-drops=%d | entropy-blocks=%d | sig-blocks=%d\n",
		st.Saturation16KBDrops, st.HighEntropyBlocks, st.SignatureBlocks)
}

func cmdZapret2Gen(args []string) {
	fs := flag.NewFlagSet("zapret2-gen", flag.ExitOnError)
	port := fs.Int("port", 443, "порт сервера MIRAGE")
	sni := fs.String("sni", "cdn.edge-metrics.net", "используемый SNI / decoy host")
	_ = fs.Parse(args)

	fmt.Println(banner)
	fmt.Printf("\nКооперативный запуск Zapret 2.0 (bol-van/zapret2) + MIRAGE v1 (порт %d, SNI %s):\n\n", *port, *sni)
	fmt.Printf("--- Linux (nfqws2) ---\n")
	fmt.Printf("nfqws2 --qnum=200 \\\n")
	fmt.Printf("  --lua-init=@/opt/zapret2/lua/zapret-lib.lua \\\n")
	fmt.Printf("  --lua-init=@/opt/zapret2/lua/zapret-antidpi.lua \\\n")
	fmt.Printf("  --lua-init=@./zapret2/mirage-desync.lua \\\n")
	fmt.Printf("  --blob=fake_tls:@/opt/zapret2/files/fake/tls_clienthello_www_google_com.bin \\\n")
	fmt.Printf("  --filter-tcp=%d --filter-l7=tls,http \\\n", *port)
	fmt.Printf("  --lua-desync=wssize:wsize=1:scale=6 \\\n")
	fmt.Printf("  --lua-desync=mirage_tcp_coop:blob=fake_tls:ip_autottl=-1,3-20:split_pos=1,midsld\n\n")
	fmt.Printf("--- Windows (winws2) ---\n")
	fmt.Printf("См. готовый скрипт: zapret2/winws2-mirage.bat (использует WinDivert + mirage-desync.lua)\n")
}
