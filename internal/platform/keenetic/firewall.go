package keenetic

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Policy struct {
	Slot          Slot
	TUN           string
	WANIfaces     []string
	LANIfaces     []string
	EndpointHosts []string
	DNSServers    []string
	MTU           int
	TUNAddr       string
}

type applied struct {
	iptables [][]string
	ip       [][]string
	ipset    [][]string
}

type Backend struct {
	Runner    Runner
	log       func(string)
	last      applied
	StateFile string

	mu              sync.Mutex
	lastPolicy      Policy
	lastPolicyTable int
	watchCancel     context.CancelFunc
}

func NewBackend(r Runner) *Backend {
	return &Backend{Runner: r, log: func(string) {}}
}

func (b *Backend) SetLogger(fn func(string)) { b.log = fn }

func (b *Backend) run(ctx context.Context, name string, args ...string) error {
	if name == "iptables" {
		for _, a := range args {
			if a == "-F" && !containsPrefix(args, "QWDTT_") && !hasChainArg(args) {
				return fmt.Errorf("refusing global iptables -F")
			}
		}
	}
	if name == "ip" && len(args) >= 2 && args[0] == "route" {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "default") && (strings.Contains(joined, "table main") || !strings.Contains(joined, "table ")) {
			return fmt.Errorf("refusing to change the main default route")
		}
	}
	_, stderr, err := b.Runner.Run(ctx, name, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %v %s", name, strings.Join(args, " "), err, stderr)
	}
	switch name {
	case "iptables":
		b.last.iptables = append(b.last.iptables, append([]string{}, args...))
	case "ip":
		b.last.ip = append(b.last.ip, append([]string{}, args...))
	case "ipset":
		b.last.ipset = append(b.last.ipset, append([]string{}, args...))
	}
	return nil
}

func hasChainArg(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, ChainPrefix) {
			return true
		}
	}
	return false
}

func containsPrefix(args []string, p string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, p) {
			return true
		}
	}
	return false
}

// policyTablesFromRules находит таблицы политик ndm по ip rule (fwmark 0xffffaa*).
func (b *Backend) policyTablesFromRules(ctx context.Context) []int {
	out, _, err := b.Runner.Run(ctx, "ip", "rule", "show")
	if err != nil {
		b.log(fmt.Sprintf("ip rule show: %v", err))
		return nil
	}
	seen := map[int]bool{}
	var tables []int
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "fwmark 0xffffaa") {
			continue
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "lookup" && i+1 < len(fields) {
				if t, err := strconv.Atoi(fields[i+1]); err == nil && t != 0 && !seen[t] {
					seen[t] = true
					tables = append(tables, t)
				}
			}
		}
	}
	return tables
}

// policyNameFile содержит имя политики Keenetic (например Policy1), трафик
// которой идёт в туннель. Чужие политики (AWG и т.п.) не трогаем.
const policyNameFile = "/opt/etc/qwdtt-router/policy"

// policyTable ищет table4 политики name в выводе "show ip policy".
func policyTable(out, name string) int {
	found := false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i := strings.Index(line, "name = "); i >= 0 && strings.Contains(line, "policy") {
			rest := strings.FieldsFunc(line[i+len("name = "):], func(r rune) bool { return r == ',' || r == ':' || r == ' ' || r == '\r' })
			found = len(rest) > 0 && rest[0] == name
			continue
		}
		if found && len(f) >= 2 && f[0] == "table4:" {
			t, _ := strconv.Atoi(f[1])
			return t
		}
	}
	return 0
}

// targetTables возвращает таблицу только выбранной политики. Нет файла - пусто.
func (b *Backend) targetTables(ctx context.Context) []int {
	data, err := os.ReadFile(policyNameFile)
	name := strings.TrimSpace(string(data))
	if err != nil || name == "" {
		return nil
	}
	want, numErr := strconv.Atoi(name)
	if numErr != nil {
		out, stderr, err := b.Runner.Run(ctx, "/bin/ndmc", "-c", "show ip policy")
		if err != nil {
			b.log(fmt.Sprintf("show ip policy: %v %s", err, stderr))
			return nil
		}
		want = policyTable(out, name)
	}
	for _, t := range b.policyTablesFromRules(ctx) {
		if t == want {
			return []int{t}
		}
	}
	return nil
}

func (b *Backend) applyPolicyDefaultRoutes(ctx context.Context, tunName string) {
	for _, t := range b.targetTables(ctx) {
		if _, stderr, err := b.Runner.Run(ctx, "ip", "route", "replace", "default", "dev", tunName, "table", strconv.Itoa(t)); err != nil {
			b.log(fmt.Sprintf("policy route table %d: %v %s", t, err, stderr))
		} else {
			b.log(fmt.Sprintf("policy route table %d: default dev %s added", t, tunName))
			b.mu.Lock()
			b.lastPolicyTable = t
			b.mu.Unlock()
		}
	}
}

func (b *Backend) watchPolicyRoute(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.mu.Lock()
			p := b.lastPolicy
			b.mu.Unlock()
			if p.TUN == "" {
				continue
			}
			for _, tbl := range b.targetTables(ctx) {
				out, _, err := b.Runner.Run(ctx, "ip", "route", "show", "table", strconv.Itoa(tbl))
				if err != nil {
					continue
				}
				if strings.Contains(out, "default dev "+p.TUN) {
					continue
				}
				if _, stderr, err := b.Runner.Run(ctx, "ip", "route", "replace", "default", "dev", p.TUN, "table", strconv.Itoa(tbl)); err != nil {
					b.log(fmt.Sprintf("watch restore table %d: %v %s", tbl, err, stderr))
				} else {
					b.log(fmt.Sprintf("policy route restored: default dev %s table %d", p.TUN, tbl))
				}
			}
		}
	}
}

func (b *Backend) Apply(ctx context.Context, p Policy) error {
	if err := RejectIfForbiddenRequested(p.Slot.Table, p.Slot.Mark); err != nil {
		return err
	}
	if p.TUN == "" {
		p.TUN = TUNName
	}
	b.log(fmt.Sprintf("apply: tun=%s slotTable=%d mark=%s", p.TUN, p.Slot.Table, p.Slot.MarkHex()))

	chains := []string{"QWDTT_MARK", "QWDTT_BYPASS", "QWDTT_LAN", "QWDTT_OUT_BYPASS"}
	for _, c := range chains {
		_ = b.run(ctx, "iptables", "-t", "mangle", "-N", c)
		if err := b.run(ctx, "iptables", "-t", "mangle", "-F", c); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	for _, pref := range []string{"100", "25090", "25100"} {
		for i := 0; i < 16; i++ {
			_, _, err := b.Runner.Run(ctx, "ip", "rule", "del", "pref", pref)
			if err != nil {
				break
			}
		}
	}

	mark := p.Slot.MarkHex()
	table := fmt.Sprintf("%d", p.Slot.Table)

	// Важно: EndpointHosts (48.102.230.100 и т.п.) НЕ добавляем в PREROUTING bypass
	// и НЕ создаём ip rule ... lookup main — иначе LAN-трафик к этому IP (SSH/Mini App)
	// уйдёт в WAN мимо туннеля. Для трафика самого роутера (OUTPUT) делаем отдельный bypass.
	for _, ep := range p.EndpointHosts {
		ip := ep
		if host, _, err := net.SplitHostPort(ep); err == nil {
			ip = host
		}
		if net.ParseIP(ip) == nil {
			continue
		}
		if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_OUT_BYPASS", "-d", ip, "-j", "RETURN"); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	ensureTUN := func() bool {
		_ = b.run(ctx, "/bin/ndmc", "-c", "interface OpkgTun0")
		if p.TUNAddr != "" {
			_ = b.run(ctx, "/bin/ndmc", "-c", "interface OpkgTun0 ip address "+p.TUNAddr)
		}
		_ = b.run(ctx, "/bin/ndmc", "-c", "interface OpkgTun0 ip global")
		_ = b.run(ctx, "/bin/ndmc", "-c", "interface OpkgTun0 up")
		for i := 0; i < 15; i++ {
			if _, _, err := b.Runner.Run(ctx, "ip", "link", "show", "dev", p.TUN); err == nil {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		_ = b.run(ctx, "ip", "tuntap", "add", "dev", p.TUN, "mode", "tun")
		if p.TUNAddr != "" {
			_ = b.run(ctx, "ip", "addr", "replace", p.TUNAddr, "dev", p.TUN)
		}
		_ = b.run(ctx, "ip", "link", "set", "dev", p.TUN, "up")
		for i := 0; i < 15; i++ {
			if _, _, err := b.Runner.Run(ctx, "ip", "link", "show", "dev", p.TUN); err == nil {
				return true
			}
			time.Sleep(200 * time.Millisecond)
		}
		return false
	}
	if !ensureTUN() {
		b.Rollback(ctx)
		return fmt.Errorf("TUN %s not available", p.TUN)
	}

	if p.MTU > 0 {
		_ = b.run(ctx, "ip", "link", "set", "dev", p.TUN, "mtu", fmt.Sprintf("%d", p.MTU))
	}

	if err := b.run(ctx, "ip", "route", "replace", "default", "dev", p.TUN, "table", table); err != nil {
		b.Rollback(ctx)
		return err
	}

	b.applyPolicyDefaultRoutes(ctx, p.TUN)

	if err := b.run(ctx, "ip", "rule", "add", "fwmark", mark, "lookup", table, "pref", "25100"); err != nil {
		b.Rollback(ctx)
		return err
	}

	// LAN -> маркировка
	if err := b.run(ctx, "iptables", "-t", "mangle", "-C", "PREROUTING", "-j", "QWDTT_MARK"); err != nil {
		if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "PREROUTING", "-j", "QWDTT_MARK"); err != nil {
			b.Rollback(ctx)
			return err
		}
	}
	if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_MARK", "-j", "QWDTT_BYPASS"); err != nil {
		b.Rollback(ctx)
		return err
	}

	// OUTPUT -> bypass только для локального трафика к серверам (TURN/VPS)
	if err := b.run(ctx, "iptables", "-t", "mangle", "-C", "OUTPUT", "-j", "QWDTT_OUT_BYPASS"); err != nil {
		if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "OUTPUT", "-j", "QWDTT_OUT_BYPASS"); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	skip := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
	for _, dst := range skip {
		if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_MARK", "-d", dst, "-j", "RETURN"); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	b.mu.Lock()
	b.lastPolicy = p
	if b.watchCancel == nil {
		wctx, cancel := context.WithCancel(context.Background())
		b.watchCancel = cancel
		go b.watchPolicyRoute(wctx)
		b.log("policy route watch started")
	}
	b.mu.Unlock()

	return nil
}

func (b *Backend) Rollback(ctx context.Context) error {
	b.mu.Lock()
	if b.watchCancel != nil {
		b.watchCancel()
		b.watchCancel = nil
	}
	b.lastPolicy = Policy{}
	b.lastPolicyTable = 0
	b.mu.Unlock()

	var errs []string
	b.RollbackDNS(ctx)
	RollbackIPSets(ctx, b.Runner)
	for _, hook := range []string{"PREROUTING", "FORWARD", "OUTPUT"} {
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "mangle", "-D", hook, "-j", "QWDTT_MARK")
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "mangle", "-D", hook, "-j", "QWDTT_OUT_BYPASS")
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "filter", "-D", hook, "-j", "QWDTT_LAN")
	}
	for _, c := range []string{"QWDTT_MARK", "QWDTT_BYPASS", "QWDTT_LAN", "QWDTT_OUT_BYPASS", "QWDTT_PRE", "QWDTT_DNS", "QWDTT_SRC_VPN"} {
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "mangle", "-F", c)
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "mangle", "-X", c)
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "filter", "-F", c)
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "filter", "-X", c)
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "nat", "-F", c)
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "nat", "-X", c)
	}
	for _, pref := range []string{"100", "25090", "25100"} {
		for i := 0; i < 16; i++ {
			_, _, err := b.Runner.Run(ctx, "ip", "rule", "del", "pref", pref)
			if err != nil {
				break
			}
		}
	}
	for _, tbl := range b.policyTablesFromRules(ctx) {
		_, _, _ = b.Runner.Run(ctx, "ip", "route", "del", "default", "dev", TUNName, "table", strconv.Itoa(tbl))
	}
	if b.last.SlotValid() {
		_, _, _ = b.Runner.Run(ctx, "ip", "route", "flush", "table", fmt.Sprintf("%d", b.lastTable()))
	}
	b.last = applied{}
	if b.StateFile != "" {
		_ = MarkStateInactive(b.StateFile)
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (a applied) SlotValid() bool { return len(a.ip) > 0 }

func (b *Backend) lastTable() int {
	for _, args := range b.last.ip {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "table ") {
			fields := strings.Fields(joined)
			for i, f := range fields {
				if f == "table" && i+1 < len(fields) {
					var t int
					fmt.Sscanf(fields[i+1], "%d", &t)
					if t != 0 {
						return t
					}
				}
			}
		}
	}
	return PreferredTable
}

func (b *Backend) EnsureApply(ctx context.Context, p Policy) (Slot, error) {
	if p.Slot.Table != 0 || p.Slot.Mark != 0 {
		if err := RejectIfForbiddenRequested(p.Slot.Table, p.Slot.Mark); err != nil {
			return Slot{}, err
		}
	}
	occ, err := DetectOccupancy(ctx, b.Runner)
	if err != nil {
		return Slot{}, err
	}
	if p.Slot.Table == 0 || p.Slot.Mark == 0 {
		slot, err := AllocateSlot(occ)
		if err != nil {
			return Slot{}, err
		}
		p.Slot = slot
	} else {
		if _, used := occ.Tables[p.Slot.Table]; used {
			return Slot{}, fmt.Errorf("slot_conflict: table %d already occupied", p.Slot.Table)
		}
		if _, used := occ.Marks[p.Slot.Mark]; used {
			return Slot{}, fmt.Errorf("slot_conflict: fwmark 0x%x already occupied", p.Slot.Mark)
		}
	}
	if err := b.Apply(ctx, p); err != nil {
		return Slot{}, err
	}
	if b.StateFile != "" {
		_ = b.SaveState(b.StateFile, NetworkState{
			Table: p.Slot.Table, Mark: p.Slot.Mark, Fwmark: p.Slot.MarkHex(),
			TUN: p.TUN, TUNAddr: p.TUNAddr, MTU: p.MTU,
			Endpoints: p.EndpointHosts, Active: true,
		})
	}
	return p.Slot, nil
}