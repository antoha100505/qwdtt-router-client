package keenetic

import (
	"context"
	"fmt"
	"net"
//	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Policy describes resources this client is allowed to create.
type Policy struct {
	Slot          Slot
	TUN           string
	WANIfaces     []string
	LANIfaces     []string
	EndpointHosts []string // TURN/WG/RAW endpoints that must bypass the tunnel
	DNSServers    []string
	MTU           int
	TUNAddr       string // e.g. 10.7.0.2/32
}

type applied struct {
	iptables [][]string
	ip       [][]string
	ipset    [][]string
}

type policyInfo struct {
	table4 int
	mark   string // "0xffffaab"
}

// Backend applies and rolls back only QWDTT_* rules.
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

// qwdttPolicyInfo находит table4 и mark политики qWDTT.
// Приоритет: description содержит "qwdtt" (case-insensitive) и политика содержит OpkgTun0.
// Fallback: ровно одна политика содержит OpkgTun0.
func (b *Backend) qwdttPolicyInfo(ctx context.Context) policyInfo {
	stdout, _, err := b.Runner.Run(ctx, "/bin/ndmc", "-c", "show ip policy")
	if err != nil {
		return policyInfo{}
	}

	type pol struct {
		desc       string
		table4     int
		mark       string
		hasOpkgTun bool
	}

	var pols []*pol
	var cur *pol

	for _, line := range strings.Split(stdout, "\n") {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "policy, name =") {
			cur = &pol{}
			parts := strings.Split(s, ",")
			for _, part := range parts {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "description =") {
					cur.desc = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(part, "description ="), ":"))
				}
			}
			pols = append(pols, cur)
			continue
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(s, "table4:") {
			fields := strings.Fields(s)
			if len(fields) >= 2 {
				if t, err := strconv.Atoi(fields[1]); err == nil {
					cur.table4 = t
				}
			}
			continue
		}
		if strings.HasPrefix(s, "mark:") {
			fields := strings.Fields(s)
			if len(fields) >= 2 {
				m := fields[1]
				if !strings.HasPrefix(m, "0x") {
					m = "0x" + m
				}
				cur.mark = m
			}
			continue
		}
		if strings.Contains(s, "interface: OpkgTun0") {
			cur.hasOpkgTun = true
		}
	}

	for _, p := range pols {
		if strings.Contains(strings.ToLower(p.desc), "qwdtt") && p.hasOpkgTun && p.table4 != 0 {
			return policyInfo{table4: p.table4, mark: p.mark}
		}
	}
	var candidates []*pol
	for _, p := range pols {
		if p.hasOpkgTun && p.table4 != 0 {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 1 {
		return policyInfo{table4: candidates[0].table4, mark: candidates[0].mark}
	}
	return policyInfo{}
}

// watchPolicyRoute периодически проверяет наличие default dev <TUN> в таблице
// политики qWDTT и восстанавливает его при исчезновении.
// Если политика не найдена при Apply (lastPolicyTable == 0), ищет её каждый тик.
func (b *Backend) watchPolicyRoute(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.mu.Lock()
			p := b.lastPolicy
			pt := b.lastPolicyTable
			b.mu.Unlock()
			if p.TUN == "" {
				continue
			}
			if pt == 0 {
				pi := b.qwdttPolicyInfo(ctx)
				if pi.table4 == 0 {
					continue
				}
				pt = pi.table4
				b.mu.Lock()
				b.lastPolicyTable = pt
				b.mu.Unlock()
				b.log(fmt.Sprintf("policy table discovered: %d", pt))
			}
			out, _, err := b.Runner.Run(ctx, "ip", "route", "show", "table", strconv.Itoa(pt))
			if err != nil {
				b.log(fmt.Sprintf("watch: ip route show table %d: %v", pt, err))
				continue
			}
			if !strings.Contains(out, "default dev "+p.TUN) {
				if _, stderr, err := b.Runner.Run(ctx, "ip", "route", "replace", "default", "dev", p.TUN, "table", strconv.Itoa(pt)); err != nil {
					b.log(fmt.Sprintf("watch: restore default table %d: %v %s", pt, err, stderr))
				} else {
					b.log(fmt.Sprintf("policy route restored: default dev %s table %d", p.TUN, pt))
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

	// Create owned chains only (для совместимости Rollback; с политикой Keenetic
	// цепочки фактически холостые — только RETURN для локальных/endpoint).
	chains := []string{"QWDTT_MARK", "QWDTT_BYPASS", "QWDTT_LAN"}
	for _, c := range chains {
		_ = b.run(ctx, "iptables", "-t", "mangle", "-N", c)
		if err := b.run(ctx, "iptables", "-t", "mangle", "-F", c); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	// Идемпотентность: сносим свои старые ip rule (pref 25090/25100).
	for _, pref := range []string{"25090", "25100"} {
		for i := 0; i < 16; i++ {
			_, _, err := b.Runner.Run(ctx, "ip", "rule", "del", "pref", pref)
			if err != nil {
				break
			}
		}
	}

	mark := p.Slot.MarkHex()
	table := fmt.Sprintf("%d", p.Slot.Table)

	// Endpoint bypass: pref 100, чтобы срабатывало раньше ndm-правила 1150.
	for _, ep := range p.EndpointHosts {
		ip := ep
		if host, _, err := net.SplitHostPort(ep); err == nil {
			ip = host
		}
		if net.ParseIP(ip) == nil {
			continue
		}
		if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_BYPASS", "-d", ip, "-j", "RETURN"); err != nil {
			b.Rollback(ctx)
			return err
		}
		if err := b.run(ctx, "ip", "rule", "add", "to", ip, "lookup", "main", "pref", "100"); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	// KeeneticOS: поднимаем OpkgTun0 через ndmc; fallback — ip tuntap.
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

	pi := b.qwdttPolicyInfo(ctx)

	if p.MTU > 0 {
		_ = b.run(ctx, "ip", "link", "set", "dev", p.TUN, "mtu", fmt.Sprintf("%d", p.MTU))
	}

	// Policy routing: marked packets via our table, default via TUN — never via main.
	if err := b.run(ctx, "ip", "route", "replace", "default", "dev", p.TUN, "table", table); err != nil {
		b.Rollback(ctx)
		return err
	}
	// Default в таблицу политики qWDTT (если OpkgTun0 в ней есть).
	if pi.table4 != 0 {
		if _, stderr, err := b.Runner.Run(ctx, "ip", "route", "replace", "default", "dev", p.TUN, "table", strconv.Itoa(pi.table4)); err != nil {
			b.Rollback(ctx)
			return fmt.Errorf("ip route replace default table %d: %v %s", pi.table4, err, stderr)
		}
	} else {
		b.log("qWDTT policy not found in ndm; default route in policy table not added")
	}
	if err := b.run(ctx, "ip", "rule", "add", "fwmark", mark, "lookup", table, "pref", "25100"); err != nil {
		b.Rollback(ctx)
		return err
	}

	// Hook our chain from PREROUTING — add jump only if absent.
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

	// RETURN для локальных сетей, чтобы не заворачивать их в туннель (если
	// в будущем появится другая логика маркировки).
	skip := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
	for _, dst := range skip {
		if err := b.run(ctx, "iptables", "-t", "mangle", "-A", "QWDTT_MARK", "-d", dst, "-j", "RETURN"); err != nil {
			b.Rollback(ctx)
			return err
		}
	}

	b.mu.Lock()
	b.lastPolicy = p
	b.lastPolicyTable = pi.table4
	if b.watchCancel == nil {
		wctx, cancel := context.WithCancel(context.Background())
		b.watchCancel = cancel
		go b.watchPolicyRoute(wctx)
	}
	b.mu.Unlock()

	return nil
}

// Rollback removes only QWDTT_* chains, our ip rules (pref 100/25090/25100 and fwmark/table slot),
// and our table default. It never runs iptables -F without a QWDTT_* chain and never
// touches the main default route or the OpkgTun interface itself.
func (b *Backend) Rollback(ctx context.Context) error {
	b.mu.Lock()
	if b.watchCancel != nil {
		b.watchCancel()
		b.watchCancel = nil
	}
	pt := b.lastPolicyTable
	b.lastPolicy = Policy{}
	b.lastPolicyTable = 0
	b.mu.Unlock()

	var errs []string
	b.RollbackDNS(ctx)
	RollbackIPSets(ctx, b.Runner)
	for _, hook := range []string{"PREROUTING", "FORWARD", "OUTPUT"} {
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "mangle", "-D", hook, "-j", "QWDTT_MARK")
		_, _, _ = b.Runner.Run(ctx, "iptables", "-t", "filter", "-D", hook, "-j", "QWDTT_LAN")
	}
	for _, c := range []string{"QWDTT_MARK", "QWDTT_BYPASS", "QWDTT_LAN", "QWDTT_PRE", "QWDTT_DNS", "QWDTT_SRC_VPN"} {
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
	if pt != 0 {
		_, _, _ = b.Runner.Run(ctx, "ip", "route", "del", "default", "dev", TUNName, "table", strconv.Itoa(pt))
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

// EnsureApply is the high-level entry: detect occupancy, allocate slot, apply, rollback on error.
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