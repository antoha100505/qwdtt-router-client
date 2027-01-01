package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/samur005/qwdtt-router-client/internal/api"
	"github.com/samur005/qwdtt-router-client/internal/connection"
	"github.com/samur005/qwdtt-router-client/internal/core"
	"github.com/samur005/qwdtt-router-client/internal/devices"
	"github.com/samur005/qwdtt-router-client/internal/dns"
	"github.com/samur005/qwdtt-router-client/internal/logs"
	"github.com/samur005/qwdtt-router-client/internal/platform/keenetic"
	"github.com/samur005/qwdtt-router-client/internal/profiles"
	"github.com/samur005/qwdtt-router-client/internal/stats"
	"github.com/samur005/qwdtt-router-client/internal/store"
)

const version = "0.3.2"

func main() {
	defDir := os.Getenv("QWDTT_DATA_DIR")
	if defDir == "" {
		defDir = "/opt/etc/qwdtt-router"
	}
	defBind := os.Getenv("QWDTT_BIND")
	if defBind == "" {
		defBind = "127.0.0.1:8787"
	}

	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	dataDir := fs.String("data-dir", defDir, "data directory (env QWDTT_DATA_DIR)")
	bind := fs.String("bind", defBind, "API bind address (env QWDTT_BIND)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `qwdtt-router %s — клиент qWDTT для KeeneticOS / Entware

Использование:
  qwdtt-router [serve] [flags]
  qwdtt-router netfilter-restore [flags]
  qwdtt-router rollback [flags]
  qwdtt-router version

Флаги:
`, version)
		fs.PrintDefaults()
	}

	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}

	switch cmd {
	case "serve", "run":
		if err := runServe(*dataDir, *bind); err != nil {
			log.Fatal(err)
		}
	case "netfilter-restore":
		if err := runRestore(*dataDir); err != nil {
			log.Fatal(err)
		}
	case "rollback":
		if err := runRollback(*dataDir); err != nil {
			log.Fatal(err)
		}
	case "version", "-version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fs.Usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		fs.Usage()
		os.Exit(2)
	}
}

type autoSettings struct {
	Autostart      bool     `json:"autostart"`
	DefaultMode    string   `json:"defaultMode"`
	TunName        string   `json:"tunName"`
	WANInterface   string   `json:"wanInterface"`
	LANInterfaces  []string `json:"lanInterfaces"`
	DeviceIDSuffix string   `json:"deviceIdSuffix"`
}

func loadAutoSettings(st *store.Store) autoSettings {
	var s autoSettings
	data, err := os.ReadFile(st.Path("settings.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoconnect: read settings: %v\n", err)
		return s
	}
	if err := json.Unmarshal(data, &s); err != nil {
		fmt.Fprintf(os.Stderr, "autoconnect: parse settings: %v\n", err)
	}
	return s
}

func loadProfiles(st *store.Store) []profiles.Profile {
	var list []profiles.Profile
	data, err := os.ReadFile(st.Path("profiles.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "autoconnect: read profiles: %v\n", err)
		return nil
	}
	if err := json.Unmarshal(data, &list); err != nil {
		fmt.Fprintf(os.Stderr, "autoconnect: parse profiles: %v\n", err)
	}
	return list
}

func loadDeviceID(st *store.Store, suffix string) string {
	var d struct {
		DeviceID string `json:"deviceId"`
	}
	if data, err := os.ReadFile(st.Path("state/device.json")); err == nil {
		if json.Unmarshal(data, &d) == nil && d.DeviceID != "" {
			return d.DeviceID
		}
	}
	if suffix == "" {
		suffix = "router"
	}
	return "qwdtt-" + suffix + "-" + fmt.Sprintf("%d", time.Now().UnixNano())
}

func runServe(dataDir, bind string) error {
	st, err := store.New(dataDir)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	lg, err := logs.New(st.Path("logs"), 4000)
	if err != nil {
		return fmt.Errorf("logs: %w", err)
	}
	defer lg.Close()

	log.SetFlags(0)
	log.SetOutput(panelWriter{lg})

	runner := keenetic.ExecRunner{}
	netb := keenetic.NewBackend(runner)
	netb.StateFile = keenetic.StatePath(dataDir)

	logf := func(m string) {
		lg.Log(logs.LevelInfo, m)
		fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("2006/01/02 15:04:05"), m)
	}
	netb.SetLogger(logf)

	col := stats.NewCollector(keenetic.TUNName)
	mgr := connection.New(connection.Options{
		Tunnel: core.DatapathTunnel{},
		Net:    netb,
		Stats:  col.Counters,
		Log:    logf,
	})

	sets := dns.SetSync(dns.NewMemorySets())
	ipset := keenetic.IPSetSync{Runner: runner}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	ok := ipset.Available(ctx)
	cancel()
	if ok {
		sets = ipset
	}
	dnsMgr := dns.NewManager(st, dns.SystemResolver{}, sets)
	dnsMgr.SetIPSetAvailable(ok)

	devMgr := devices.NewManager(st, runner, []string{"br0", "br1"})

	srv := api.New(st, mgr, lg, col.Counters)
	srv.SetDNS(dnsMgr)
	srv.SetDevices(devMgr)
	srv.SetCollector(col)
	srv.SetBackend(netb)

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-sigCtx.Done()
		_ = mgr.Disconnect()
		_ = keenetic.MarkStateInactive(keenetic.StatePath(dataDir))
		_ = netb.RollbackAll(context.Background())
		_ = srv.Shutdown(context.Background())
	}()

	fmt.Fprintf(os.Stderr, "qwdtt-router %s listening on %s, data-dir %s\n", version, bind, dataDir)

	// Автоподключение при старте.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "autoconnect panic: %v\n", r)
			}
		}()
		fmt.Fprintf(os.Stderr, "autoconnect: goroutine started\n")
		time.Sleep(5 * time.Second)

		set := loadAutoSettings(st)
		fmt.Fprintf(os.Stderr, "autoconnect: autostart=%v\n", set.Autostart)
		if !set.Autostart {
			return
		}

		list := loadProfiles(st)
		var prof profiles.Profile
		found := false
		for _, p := range list {
			if p.Active {
				prof, found = p, true
				break
			}
		}
		if !found && len(list) > 0 {
			prof, found = list[0], true
		}
		if !found {
			fmt.Fprintf(os.Stderr, "autoconnect: no profiles\n")
			return
		}
		if err := prof.Validate(); err != nil {
			fmt.Fprintf(os.Stderr, "autoconnect: profile validation: %v\n", err)
			return
		}

		mode := prof.Mode
		if mode == "" {
			mode = set.DefaultMode
		}
		lan := ""
		if len(set.LANInterfaces) > 0 {
			lan = set.LANInterfaces[0]
		}
		err := mgr.Connect(sigCtx, connection.ConnectRequest{
			Profile:       prof,
			Mode:          mode,
			TunName:       set.TunName,
			LAN:           lan,
			LANList:       set.LANInterfaces,
			WAN:           set.WANInterface,
			AutoReconnect: true,
			DeviceID:      loadDeviceID(st, set.DeviceIDSuffix),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "autoconnect: %v\n", err)
			return
		}
		fmt.Fprintf(os.Stderr, "autoconnect: tunnel started\n")
	}()

	if err := srv.Start(bind); err != nil && err.Error() != "http: Server closed" {
		return err
	}
	return nil
}

// panelWriter пишет строку в stderr (файл лога) и в буфер панели.
type panelWriter struct{ lg *logs.Logger }

func (w panelWriter) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	w.lg.Capture(msg)
	fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().Format("2006/01/02 15:04:05"), msg)
	return len(p), nil
}

func runRestore(dataDir string) error {
	b := keenetic.NewBackend(keenetic.ExecRunner{})
	st, err := keenetic.LoadState(keenetic.StatePath(dataDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return b.Restore(context.Background(), st)
}

func runRollback(dataDir string) error {
	b := keenetic.NewBackend(keenetic.ExecRunner{})
	if err := b.RollbackAll(context.Background()); err != nil {
		return err
	}
	return keenetic.MarkStateInactive(keenetic.StatePath(dataDir))
}