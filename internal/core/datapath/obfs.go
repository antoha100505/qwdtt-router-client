// SPDX-License-Identifier: MIT
// obfs.go — WebRTC SRTP-like obfuscation for DTLS traffic
package datapath

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/chacha20poly1305"
)

type aeadEntry struct {
	key  [32]byte
	aead cipher.AEAD
}

var (
	aeadFast atomic.Pointer[aeadEntry]
	aeadMu   sync.Mutex
	aeadMap  = make(map[[32]byte]cipher.AEAD)
)

func getAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes", wrapKeyLen)
	}
	// Lock-free fast path (обычно один ключ на процесс).
	if e := aeadFast.Load(); e != nil && bytes.Equal(e.key[:], key) {
		return e.aead, nil
	}

	var k [32]byte
	copy(k[:], key)

	aeadMu.Lock()
	defer aeadMu.Unlock()

	if a, ok := aeadMap[k]; ok {
		aeadFast.Store(&aeadEntry{key: k, aead: a})
		return a, nil
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	aeadMap[k] = aead
	aeadFast.Store(&aeadEntry{key: k, aead: aead})
	return aead, nil
}

// ─── Configuration ───

type ObfsConfig struct {
	SSRC        uint32
	PayloadType uint8
	PaddingMax  int
}

func NewObfsConfig(mode string) *ObfsConfig {
	var buf [4]byte
	rand.Read(buf[:])

	pt := uint8(111)
	pad := 24
	if normalizeObfsMode(mode) == "video" {
		pt = 96
		pad = 60
	}
	return &ObfsConfig{
		SSRC:        binary.BigEndian.Uint32(buf[:]),
		PayloadType: pt,
		PaddingMax:  pad,
	}
}

func normalizeObfsMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "video") {
		return "video"
	}
	return "audio"
}

// ─── Per-direction state ───

type ObfsState struct {
	initSeq uint16
	initTs  uint32
	count   uint64
	rng     uint64
	buf     []byte
}

func NewObfsState() *ObfsState {
	var buf [6]byte
	rand.Read(buf[:])
	var seed [8]byte
	rand.Read(seed[:])
	rng := binary.LittleEndian.Uint64(seed[:])
	if rng == 0 {
		rng = 0x9e3779b97f4a7c15
	}
	return &ObfsState{
		initSeq: binary.BigEndian.Uint16(buf[0:2]),
		initTs:  binary.BigEndian.Uint32(buf[2:6]),
		rng:     rng,
	}
}

func (s *ObfsState) nextRand() uint64 {
	x := s.rng
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	s.rng = x
	return x * 0x2545F4914F6CDD1D
}

// ─── Nonce ───

func obfsBuildNonce(nonce *[12]byte, ssrc uint32, seq uint16, ts uint32) {
	binary.BigEndian.PutUint32(nonce[0:4], ssrc)
	binary.BigEndian.PutUint16(nonce[4:6], seq)
	nonce[6], nonce[7] = 0, 0
	binary.BigEndian.PutUint32(nonce[8:12], ts)
}

const (
	rtpHeaderLenFull   = 24
	rtpHeaderLenLegacy = 12
)

// ─── Wrap ───

func obfsWrapPacket(key, payload []byte, cfg *ObfsConfig, state *ObfsState) ([]byte, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(payload) == 0 {
		return nil, errors.New("obfs: empty payload")
	}

	c := state.count
	state.count++

	seq := state.initSeq + uint16(c)
	ts := state.initTs + uint32(c)*960 + uint32(c>>16)

	var nonce [12]byte
	obfsBuildNonce(&nonce, cfg.SSRC, seq, ts)

	padRand := 0
	if cfg.PaddingMax > 0 {
		padRand = int(state.nextRand() % uint64(cfg.PaddingMax))
	}
	padTotal := padRand + 1

	headerLen := rtpHeaderLenLegacy
	outLen := headerLen + len(payload) + chacha20poly1305.Overhead + padTotal

	// Переиспользуем буфер состояния (single-writer per state).
	out := state.buf
	if cap(out) < outLen {
		out = make([]byte, outLen)
	} else {
		out = out[:outLen]
	}

	out[0] = 0x80 | 0x20 // V=2, P=1, X=0
	out[1] = cfg.PayloadType & 0x7F
	binary.BigEndian.PutUint16(out[2:4], seq)
	binary.BigEndian.PutUint32(out[4:8], ts)
	binary.BigEndian.PutUint32(out[8:12], cfg.SSRC)

	aead, err := getAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("obfs: cipher init: %w", err)
	}
	sealed := aead.Seal(out[headerLen:headerLen], nonce[:], payload, out[:headerLen])

	padStart := headerLen + len(sealed)
	rem := padRand
	idx := padStart
	for rem > 0 {
		rv := state.nextRand()
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], rv)
		n := rem
		if n > 8 {
			n = 8
		}
		copy(out[idx:idx+n], tmp[:n])
		idx += n
		rem -= n
	}

	out[outLen-1] = byte(padTotal)
	state.buf = out
	return out, nil
}

// ─── Unwrap ───

func obfsUnwrapPacket(key, wire, dst []byte) (int, error) {
	if len(key) != wrapKeyLen {
		return 0, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(wire) < rtpHeaderLenLegacy+1 {
		return 0, errors.New("obfs: packet too short")
	}
	if (wire[0] >> 6) != 2 {
		return 0, errors.New("obfs: not RTP v2")
	}

	headerLen := rtpHeaderLenLegacy
	if wire[0]&0x10 != 0 {
		headerLen = rtpHeaderLenFull
	}
	if len(wire) < headerLen+1 {
		return 0, errors.New("obfs: packet too short for declared extension")
	}

	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	ssrc := binary.BigEndian.Uint32(wire[8:12])

	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-headerLen {
			return 0, fmt.Errorf("obfs: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}

	ciphertextLen := payloadEnd - headerLen
	if ciphertextLen <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no payload after stripping header/padding")
	}
	if ciphertextLen-chacha20poly1305.Overhead > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}

	var nonce [12]byte
	obfsBuildNonce(&nonce, ssrc, seq, ts)

	aead, err := getAEAD(key)
	if err != nil {
		return 0, fmt.Errorf("obfs: cipher init: %w", err)
	}
	plain, err := aead.Open(dst[:0], nonce[:], wire[headerLen:payloadEnd], wire[:headerLen])
	if err != nil {
		return 0, fmt.Errorf("obfs: auth: %w", err)
	}
	return len(plain), nil
}

// ─── Detection ───

func obfsIsRTPPacket(wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy+1 {
		return false
	}
	if (wire[0] >> 6) != 2 {
		return false
	}
	pt := wire[1] & 0x7F
	return pt == 111 || pt == 96
}