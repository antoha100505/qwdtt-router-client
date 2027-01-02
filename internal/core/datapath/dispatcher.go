package datapath

import (
	"context"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var pktFree = make(chan []byte, 1024)

func getPktBuf(size int) []byte {
	if size <= 2048 {
		select {
		case b := <-pktFree:
			return b[:size]
		default:
			return make([]byte, size, 2048)
		}
	}
	return make([]byte, size)
}

func putPktBuf(b []byte) {
	if cap(b) < 2048 {
		return
	}
	select {
	case pktFree <- b[:cap(b)]:
	default:
	}
}

const (
	returnChBuf = 512
	prioBuf     = 32
	maxDwellMS  = 15
	prioThreshold = 128
)

func chunkSizeFor(pktSize int) int {
	switch {
	case pktSize > 1100:
		return 64
	case pktSize >= 701:
		return 24
	case pktSize >= 301:
		return 8
	case pktSize >= 101:
		return 3
	default:
		return 1
	}
}

type WorkerSlot struct {
	ID     int
	SendCh chan []byte
	PrioCh chan []byte
}

type Dispatcher struct {
	tunReadCount    uint64
	tunSentCount    uint64
	tunDroppedCount uint64

	localConn  net.PacketConn
	tunFile    *os.File
	ready      chan struct{}
	clientAddr atomic.Pointer[net.Addr]
	workersPtr atomic.Pointer[[]*WorkerSlot]
	mu         sync.Mutex // только для Register/Unregister

	ReturnCh chan []byte
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	stats    *Stats
	firstPktUp    uint32
	firstPktDown  uint32
	firstReadErr  uint32
	firstWriteErr uint32
}

func NewDispatcher(ctx context.Context, localConn net.PacketConn, stats *Stats) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	close(ready)
	d := &Dispatcher{
		localConn: localConn,
		ready:     ready,
		ReturnCh:  make(chan []byte, returnChBuf),
		ctx:       dctx,
		cancel:    dcancel,
		stats:     stats,
	}
	empty := []*WorkerSlot{}
	d.workersPtr.Store(&empty)
	d.wg.Add(2)
	go d.readLoop()
	go d.writeLoop()
	return d
}

func NewDispatcherPendingTUN(ctx context.Context, stats *Stats) *Dispatcher {
	dctx, dcancel := context.WithCancel(ctx)
	d := &Dispatcher{
		ready:    make(chan struct{}),
		ReturnCh: make(chan []byte, returnChBuf),
		ctx:      dctx,
		cancel:   dcancel,
		stats:    stats,
	}
	empty := []*WorkerSlot{}
	d.workersPtr.Store(&empty)
	d.wg.Add(2)
	go d.readLoop()
	go d.writeLoop()
	return d
}

func (d *Dispatcher) AttachTUN(f *os.File) {
	d.tunFile = f
	close(d.ready)
}

func (d *Dispatcher) Shutdown() {
	d.cancel()
	d.wg.Wait()
}

func (d *Dispatcher) Register(w *WorkerSlot) {
	d.mu.Lock()
	old := *d.workersPtr.Load()
	nw := make([]*WorkerSlot, len(old)+1)
	copy(nw, old)
	nw[len(old)] = w
	d.workersPtr.Store(&nw)
	count := len(nw)
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d зарегистрирован (всего: %d)", w.ID, count)
}

func (d *Dispatcher) Unregister(slot *WorkerSlot) {
	d.mu.Lock()
	old := *d.workersPtr.Load()
	nw := make([]*WorkerSlot, 0, len(old))
	for _, w := range old {
		if w != slot {
			nw = append(nw, w)
		}
	}
	d.workersPtr.Store(&nw)
	remaining := len(nw)
	d.mu.Unlock()
	log.Printf("[ДИСП] Воркер #%d отключён (осталось: %d)", slot.ID, remaining)
}

func (d *Dispatcher) readLoop() {
	defer d.wg.Done()

	select {
	case <-d.ctx.Done():
		return
	case <-d.ready:
	}
	if d.tunFile != nil {
		rawDiagf("readLoop: разблокирован, начинаю читать из tunFile (fd=%v)", d.tunFile.Fd())
	}

	readBuf := make([]byte, readBufSize+80)
	var rrIndex, rrCount int
	var chunkStartTs, lastPktTime int64
	var pktCounter uint64
	var bytesUp int64
	flushAt := time.Now().Add(100 * time.Millisecond)

	for {
		if err := d.ctx.Err(); err != nil {
			return
		}

		var n int
		var addr net.Addr
		var err error
		if d.tunFile != nil {
			// Читаем сразу в буфер из пула — без промежуточного copy.
			buf := getPktBuf(readBufSize + 80)
			n, err = d.tunFile.Read(buf)
			if err != nil {
				putPktBuf(buf)
				if d.ctx.Err() != nil {
					return
				}
				if atomic.CompareAndSwapUint32(&d.firstReadErr, 0, 1) {
					rawDiagf("readLoop: первая ошибка чтения из tunFile: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			readBuf = buf[:n]
		} else {
			n, addr, err = d.localConn.ReadFrom(readBuf)
			if err != nil {
				if d.ctx.Err() != nil {
					return
				}
				if atomic.CompareAndSwapUint32(&d.firstReadErr, 0, 1) {
					rawDiagf("readLoop: первая ошибка чтения из localConn: %v", err)
				}
				time.Sleep(10 * time.Millisecond)
				continue
			}
			d.clientAddr.Store(&addr)
		}

		bytesUp += int64(n)
		if d.tunFile != nil {
			c := atomic.AddUint64(&d.tunReadCount, 1)
			if c%20000 == 0 {
				rawDiagf("readLoop: прочитано из TUN=%d отправлено=%d дропнуто=%d",
					c, atomic.LoadUint64(&d.tunSentCount), atomic.LoadUint64(&d.tunDroppedCount))
			}
		}
		if atomic.CompareAndSwapUint32(&d.firstPktUp, 0, 1) {
			if d.tunFile != nil {
				log.Printf("[ДИСП] [ДЕБАГ] Получен ПЕРВЫЙ пакет от TUN (%d байт)", n)
			} else {
				log.Printf("[ДИСП] [ДЕБАГ] Получен ПЕРВЫЙ пакет от локального WireGuard (%d байт) с адреса %s", n, addr.String())
			}
		}

		ws := d.workersPtr.Load()
		nw := len(*ws)
		if nw == 0 {
			if d.tunFile != nil {
				putPktBuf(readBuf)
			}
			continue
		}
		workers := *ws

		pkt := readBuf
		pktSize := n
		if d.tunFile == nil {
			// localConn: readBuf переиспользуется, нужен свой буфер.
			pkt = getPktBuf(n)
			copy(pkt, readBuf[:n])
		} else {
			pkt = pkt[:n]
		}

		// time.Now() через VDSO, но не на каждый пакет — раз в 16.
		pktCounter++
		var now int64
		if pktCounter&15 == 0 {
			now = time.Now().UnixMilli()
			if lastPktTime > 0 && now-lastPktTime > 10 {
				rrIndex = (rrIndex + 1) % nw
				rrCount = 0
				chunkStartTs = now
			}
			lastPktTime = now
			if chunkStartTs != 0 && now-chunkStartTs >= maxDwellMS {
				rrIndex = (rrIndex + 1) % nw
				rrCount = 0
				chunkStartTs = now
			}
		}

		if pktSize <= prioThreshold {
			idx := rrIndex % nw
			sentPrio := false
			select {
			case workers[idx].PrioCh <- pkt:
				sentPrio = true
			default:
				for i := 1; i < nw; i++ {
					alt := (idx + i) % nw
					select {
					case workers[alt].PrioCh <- pkt:
						sentPrio = true
					default:
					}
					if sentPrio {
						break
					}
				}
			}
			if sentPrio {
				if d.tunFile != nil {
					atomic.AddUint64(&d.tunSentCount, 1)
				}
				if pktCounter&255 == 0 {
					d.stats.TotalBytesUp.Add(bytesUp)
					bytesUp = 0
				}
				continue
			}
		}

		chunk := chunkSizeFor(pktSize)
		sent := false
		idx := rrIndex % nw
		w := workers[idx]
		select {
		case w.SendCh <- pkt:
			sent = true
			rrCount++
			if rrCount >= chunk {
				rrIndex = (idx + 1) % nw
				rrCount = 0
				chunkStartTs = time.Now().UnixMilli()
			}
		default:
			for i := 1; i < nw; i++ {
				altIdx := (idx + i) % nw
				select {
				case workers[altIdx].SendCh <- pkt:
					sent = true
					rrIndex = altIdx
					rrCount = 1
					chunkStartTs = time.Now().UnixMilli()
				default:
				}
				if sent {
					break
				}
			}
		}

		if sent {
			if d.tunFile != nil {
				atomic.AddUint64(&d.tunSentCount, 1)
			}
		} else {
			rrIndex = (idx + 1) % nw
			rrCount = 0
			putPktBuf(pkt)
			if d.tunFile != nil {
				c := atomic.AddUint64(&d.tunDroppedCount, 1)
				if c == 1 || c%50 == 0 {
					rawDiagf("readLoop: пакет из TUN ДРОПНУТ — все воркеры перегружены (дропнуто всего=%d)", c)
				}
			}
		}

		if pktCounter&255 == 0 || time.Now().After(flushAt) {
			d.stats.TotalBytesUp.Add(bytesUp)
			bytesUp = 0
			flushAt = time.Now().Add(100 * time.Millisecond)
		}
	}
}

func (d *Dispatcher) writeLoop() {
	defer d.wg.Done()

	select {
	case <-d.ctx.Done():
		return
	case <-d.ready:
	}

	var bytesDown int64
	flushAt := time.Now().Add(100 * time.Millisecond)
	var counter uint64

	for {
		select {
		case <-d.ctx.Done():
			if bytesDown > 0 {
				d.stats.TotalBytesDown.Add(bytesDown)
			}
			return
		case pkt := <-d.ReturnCh:
			counter++
			if d.tunFile != nil {
				if atomic.CompareAndSwapUint32(&d.firstPktDown, 0, 1) {
					log.Printf("[ДИСП] [ДЕБАГ] Отправляем ПЕРВЫЙ пакет обратно в TUN (%d байт)", len(pkt))
				}
				if _, err := d.tunFile.Write(pkt); err != nil {
					if d.ctx.Err() != nil {
						putPktBuf(pkt)
						return
					}
					if atomic.CompareAndSwapUint32(&d.firstWriteErr, 0, 1) {
						rawDiagf("writeLoop: первая ошибка записи в tunFile: %v", err)
					}
				}
				bytesDown += int64(len(pkt))
				putPktBuf(pkt)
			} else {
				addrPtr := d.clientAddr.Load()
				if addrPtr == nil {
					putPktBuf(pkt)
					continue
				}
				addr := *addrPtr
				if atomic.CompareAndSwapUint32(&d.firstPktDown, 0, 1) {
					log.Printf("[ДИСП] [ДЕБАГ] Отправляем ПЕРВЫЙ пакет обратно локальному WireGuard (%d байт) на адрес %s", len(pkt), addr.String())
				}
				if _, err := d.localConn.WriteTo(pkt, addr); err != nil {
					if d.ctx.Err() != nil {
						putPktBuf(pkt)
						return
					}
				}
				bytesDown += int64(len(pkt))
				putPktBuf(pkt)
			}
			if counter&255 == 0 || time.Now().After(flushAt) {
				d.stats.TotalBytesDown.Add(bytesDown)
				bytesDown = 0
				flushAt = time.Now().Add(100 * time.Millisecond)
			}
		}
	}
}