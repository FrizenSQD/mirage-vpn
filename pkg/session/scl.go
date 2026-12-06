package session

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/shaper"
)

const (
	// MaxChunkPayload keeps single SCL data frames well below Sub-16KB budgets.
	MaxChunkPayload   = 2800
	sendQueueCapacity = 4096
	ctrlQueueCapacity = 4096
	retransmitEvery   = 200 * time.Millisecond
	retransmitRTO     = 800 * time.Millisecond
	maxRetransmits    = 12
)

var (
	ErrSessionClosed = errors.New("mirage/session: session closed")
	ErrStreamClosed  = errors.New("mirage/session: stream closed")
)

type queuedPacket struct {
	msgID       uint64
	seq         uint64
	wire        []byte
	requiresAck bool
}

type inFlightPacket struct {
	id         uint64
	plain      []byte // Re-sealed with a fresh Seq/Nonce on every retransmission (QUIC-style anti-DPI & replay safety)
	seqs       []uint64
	sentAt     time.Time
	dispatched bool // Only start RTO timer once actually popped by a carrier (prevents bufferbloat retransmit storms!)
	retries    int
}

// Stats holds real-time counters for observability and adaptive scheduling.
type Stats struct {
	PacketsSent      uint64
	PacketsRecv      uint64
	BytesSent        uint64
	BytesRecv        uint64
	Retransmissions  uint64
	ActiveStreams    int
	PolicyUpdates    uint64
	Epoch            uint16
}

// Session implements the Session Continuity Layer (SCL):
// a single post-quantum encrypted logical VPN session spanning arbitrarily many ephemeral carriers.
type Session struct {
	ID       [mcrypto.SessionIDSize]byte
	IsClient bool

	cipher *mcrypto.CipherState
	shaper *shaper.Shaper

	codecMu sync.RWMutex
	codec   *entropy.Codec

	streamMu     sync.Mutex
	streams      map[uint32]*Stream
	nextStreamID uint32
	acceptCh     chan *Stream

	// Outbound queues (high-priority non-blocking ctrlCh prevents IngestWirePacket <-> sendCh deadlocks!).
	ctrlCh    chan queuedPacket
	sendCh    chan queuedPacket
	wakeupCh  chan struct{} // Event-driven wakeup for idle carriers (eliminates constant polling!)
	inflightM sync.Mutex
	nextMsgID uint64
	inflight  map[uint64]*inFlightPacket // msgID -> inFlightPacket
	seqToMsg  map[uint64]uint64          // wireSeq -> msgID

	// Optional callbacks (protected by cbMu for race-free registration from OnNewSession).
	cbMu           sync.RWMutex
	OnDatagram     func(target string, payload []byte)
	OnPolicyUpdate func(p shaper.MorphPolicy)
	OnASNReport    func(raw []byte)
	OnMigrateHint  func(raw []byte)
	OnSessionClose func()

	lastActivity   atomic.Int64 // UnixNano for server-side TTL garbage collection
	udpActiveUntil atomic.Int64 // Keeps carrier awake briefly (~2s) after sending a UDP datagram to fetch its reply
	packetCounter  atomic.Int64
	packetsSent   atomic.Uint64
	packetsRecv   atomic.Uint64
	bytesSent     atomic.Uint64
	bytesRecv     atomic.Uint64
	retransmits   atomic.Uint64
	policyUpdates atomic.Uint64

	closeOnce sync.Once
	closedCh  chan struct{}
}

func NewSession(id [mcrypto.SessionIDSize]byte, keys *mcrypto.SessionKeys, isClient bool, policy shaper.MorphPolicy) (*Session, error) {
	cs, err := mcrypto.NewCipherState(id, keys, isClient)
	if err != nil {
		return nil, err
	}
	startID := uint32(1)
	if !isClient {
		startID = 2
	}
	s := &Session{
		ID:           id,
		IsClient:     isClient,
		cipher:       cs,
		shaper:       shaper.New(policy),
		codec:        entropy.NewCodec(keys.EntropyKey),
		streams:      make(map[uint32]*Stream),
		nextStreamID: startID,
		acceptCh:     make(chan *Stream, 512),
		ctrlCh:       make(chan queuedPacket, ctrlQueueCapacity),
		sendCh:       make(chan queuedPacket, sendQueueCapacity),
		wakeupCh:     make(chan struct{}, 1),
		inflight:     make(map[uint64]*inFlightPacket),
		seqToMsg:     make(map[uint64]uint64),
		closedCh:     make(chan struct{}),
	}
	s.Touch()
	go s.retransmitLoop()
	return s, nil
}

// SetCallbacks atomically configures session event handlers (race-free under -race).
func (s *Session) SetOnDatagram(fn func(target string, payload []byte)) {
	s.cbMu.Lock()
	s.OnDatagram = fn
	s.cbMu.Unlock()
}

func (s *Session) SetOnASNReport(fn func(raw []byte)) {
	s.cbMu.Lock()
	s.OnASNReport = fn
	s.cbMu.Unlock()
}

func (s *Session) SetOnMigrateHint(fn func(raw []byte)) {
	s.cbMu.Lock()
	s.OnMigrateHint = fn
	s.cbMu.Unlock()
}

func (s *Session) SetOnSessionClose(fn func()) {
	s.cbMu.Lock()
	s.OnSessionClose = fn
	s.cbMu.Unlock()
}

// Touch updates the session's last activity timestamp for server-side idle eviction.
func (s *Session) Touch() {
	s.lastActivity.Store(time.Now().UnixNano())
}

// LastActivity returns when this session last sent or received traffic.
func (s *Session) LastActivity() time.Time {
	return time.Unix(0, s.lastActivity.Load())
}

// HasActiveStreams reports whether any multiplexed TCP stream is open OR a recent UDP datagram awaits a reply.
func (s *Session) HasActiveStreams() bool {
	s.streamMu.Lock()
	n := len(s.streams)
	s.streamMu.Unlock()
	if n > 0 {
		return true
	}
	return time.Now().UnixNano() < s.udpActiveUntil.Load()
}

func (s *Session) notifyActivity() {
	select {
	case s.wakeupCh <- struct{}{}:
	default:
	}
}

// WaitActivity blocks until outbound data/stream activity arrives, maxWait elapses, or ctx/session closes.
// Returns true if woken by real activity, false on idle timeout.
func (s *Session) WaitActivity(ctx context.Context, maxWait time.Duration) bool {
	if s.HasPendingOutbound() || s.HasActiveStreams() {
		return true
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-s.wakeupCh:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	case <-s.closedCh:
		return false
	}
}

// SendSessionClose notifies the peer that this session is terminating so server memory is freed immediately.
func (s *Session) SendSessionClose() error {
	return s.enqueueControl(false, Frame{Type: FrameSessionClose})
}

// SendASNReport transmits an anonymous per-ASN strategy report to the server (Collective blockcheck2).
func (s *Session) SendASNReport(reportJSON []byte) error {
	return s.enqueueControl(true, Frame{
		Type:    FrameASNReport,
		Payload: reportJSON,
	})
}

// PushMigrateHint (server -> client) delivers a ProbeSentinel early-warning migration hint before IP blocking.
func (s *Session) PushMigrateHint(hintJSON []byte) error {
	return s.enqueueControl(true, Frame{
		Type:    FrameMigrateHint,
		Payload: hintJSON,
	})
}

func (s *Session) Policy() shaper.MorphPolicy {
	return s.shaper.Policy()
}

func (s *Session) UpdatePolicy(p shaper.MorphPolicy) {
	s.shaper.UpdatePolicy(p)
}

func (s *Session) Codec() *entropy.Codec {
	s.codecMu.RLock()
	defer s.codecMu.RUnlock()
	return s.codec
}

func (s *Session) refreshCodec() {
	s.codecMu.Lock()
	s.codec = entropy.NewCodec(s.cipher.EntropyKey())
	s.codecMu.Unlock()
}

func (s *Session) Stats() Stats {
	s.streamMu.Lock()
	active := len(s.streams)
	s.streamMu.Unlock()
	return Stats{
		PacketsSent:     s.packetsSent.Load(),
		PacketsRecv:     s.packetsRecv.Load(),
		BytesSent:       s.bytesSent.Load(),
		BytesRecv:       s.bytesRecv.Load(),
		Retransmissions: s.retransmits.Load(),
		ActiveStreams:   active,
		PolicyUpdates:   s.policyUpdates.Load(),
		Epoch:           s.cipher.CurrentEpoch(),
	}
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		s.streamMu.Lock()
		for _, st := range s.streams {
			st.forceClose()
		}
		s.streams = make(map[uint32]*Stream)
		s.streamMu.Unlock()
	})
	return nil
}

func (s *Session) Closed() <-chan struct{} {
	return s.closedCh
}

// PushMorphPolicy (called by server) dynamically updates client shaping/entropy/Sub-16KB policy in-flight.
func (s *Session) PushMorphPolicy(p shaper.MorphPolicy) error {
	raw, err := p.Marshal()
	if err != nil {
		return err
	}
	s.UpdatePolicy(p)
	return s.enqueueControl(true, Frame{
		Type:    FrameMorphUpdate,
		Payload: raw,
	})
}

// TriggerRekey advances the session to Epoch+1 (Perfect Forward Secrecy) and informs the peer.
func (s *Session) TriggerRekey() (uint16, error) {
	ep, err := s.cipher.Ratchet()
	if err != nil {
		return 0, err
	}
	s.refreshCodec()
	err = s.enqueueFrames(true, Frame{
		Type:        FrameRekey,
		SeqOrOffset: uint64(ep),
	})
	return ep, err
}

// SendDatagram encapsulates a UDP datagram directly inside SCL and opens a short reply window.
func (s *Session) SendDatagram(target string, payload []byte) error {
	raw, err := EncodeDatagramPayload(target, payload)
	if err != nil {
		return err
	}
	s.udpActiveUntil.Store(time.Now().Add(2 * time.Second).UnixNano())
	return s.enqueueFrames(false, Frame{
		Type:    FrameDatagram,
		Payload: raw,
	})
}

func (s *Session) enqueueFrames(requiresAck bool, frames ...Frame) error {
	return s.enqueuePacket(requiresAck, false, frames...)
}

// enqueueControl pushes high-priority control frames (ACK, StreamOpenOK/Err, MorphUpdate, MigrateHint)
// into ctrlCh WITHOUT EVER BLOCKING so IngestWirePacket can never deadlock against a full data sendCh!
func (s *Session) enqueueControl(requiresAck bool, frames ...Frame) error {
	return s.enqueuePacket(requiresAck, true, frames...)
}

func (s *Session) enqueuePacket(requiresAck bool, control bool, frames ...Frame) error {
	select {
	case <-s.closedCh:
		return ErrSessionClosed
	default:
	}

	plain, err := MarshalFrames(frames...)
	if err != nil {
		return err
	}
	flags := byte(0)
	if requiresAck {
		flags = 0x01
	}
	wire, seq, err := s.cipher.SealPacket(flags, plain)
	if err != nil {
		return err
	}

	var mid uint64
	if requiresAck {
		s.inflightM.Lock()
		s.nextMsgID++
		mid = s.nextMsgID
		s.inflight[mid] = &inFlightPacket{
			id:         mid,
			plain:      plain,
			seqs:       []uint64{seq},
			sentAt:     time.Now(),
			dispatched: false,
		}
		s.seqToMsg[seq] = mid
		s.inflightM.Unlock()
	}

	s.packetsSent.Add(1)
	s.bytesSent.Add(uint64(len(wire)))
	s.Touch()

	qp := queuedPacket{msgID: mid, seq: seq, wire: wire, requiresAck: requiresAck}
	if control {
		select {
		case s.ctrlCh <- qp:
			s.notifyActivity()
		case <-s.closedCh:
			return ErrSessionClosed
		default:
			// Never block IngestWirePacket if ctrlCh is momentarily saturated; retransmitLoop recovers reliable frames.
			s.notifyActivity()
		}
		return nil
	}

	select {
	case s.sendCh <- qp:
		s.notifyActivity()
		return nil
	case <-s.closedCh:
		return ErrSessionClosed
	}
}

func (s *Session) markDispatched(msgID uint64) {
	if msgID == 0 {
		return
	}
	s.inflightM.Lock()
	if pkt, ok := s.inflight[msgID]; ok {
		pkt.dispatched = true
		pkt.sentAt = time.Now()
	}
	s.inflightM.Unlock()
}

func (s *Session) ackSeq(seq uint64) {
	s.inflightM.Lock()
	defer s.inflightM.Unlock()
	mid, ok := s.seqToMsg[seq]
	if !ok {
		return
	}
	pkt, exists := s.inflight[mid]
	if exists {
		for _, sq := range pkt.seqs {
			delete(s.seqToMsg, sq)
		}
		delete(s.inflight, mid)
	} else {
		delete(s.seqToMsg, seq)
	}
}

func (s *Session) retransmitLoop() {
	ticker := time.NewTicker(retransmitEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case now := <-ticker.C:
			type resendItem struct {
				mid   uint64
				plain []byte
			}
			var toResend []resendItem
			s.inflightM.Lock()
			for mid, pkt := range s.inflight {
				// Only retransmit packets that were actually dispatched onto a carrier (prevents queue storm!).
				if !pkt.dispatched {
					continue
				}
				if now.Sub(pkt.sentAt) >= retransmitRTO {
					if pkt.retries >= maxRetransmits {
						for _, sq := range pkt.seqs {
							delete(s.seqToMsg, sq)
						}
						delete(s.inflight, mid)
						continue
					}
					pkt.retries++
					pkt.sentAt = now
					toResend = append(toResend, resendItem{mid: mid, plain: pkt.plain})
				}
			}
			s.inflightM.Unlock()

			for _, item := range toResend {
				// Re-seal with a brand-new Seq/Nonce (QUIC-style): defeats DPI retransmission fingerprinting
				// and never falls behind the peer's anti-replay sliding window.
				freshWire, freshSeq, err := s.cipher.SealPacket(0x01, item.plain)
				if err != nil {
					continue
				}
				s.inflightM.Lock()
				if pkt, ok := s.inflight[item.mid]; ok {
					pkt.seqs = append(pkt.seqs, freshSeq)
					s.seqToMsg[freshSeq] = item.mid
				}
				s.inflightM.Unlock()

				s.retransmits.Add(1)
				s.packetsSent.Add(1)
				s.bytesSent.Add(uint64(len(freshWire)))
				select {
				case s.ctrlCh <- queuedPacket{msgID: item.mid, seq: freshSeq, wire: freshWire, requiresAck: true}:
					s.notifyActivity()
				case <-s.closedCh:
					return
				default:
				}
			}
		}
	}
}

// HasPendingOutbound reports whether there are packets ready to be drained by a carrier.
func (s *Session) HasPendingOutbound() bool {
	return len(s.ctrlCh) > 0 || len(s.sendCh) > 0
}

// PopOutboundBatch pulls one or more sealed wire packets up to maxBytes for a carrier transport.
// Always prioritizes ctrlCh (ACKs / StreamOpenOK / control frames) before data sendCh!
func (s *Session) PopOutboundBatch(ctx context.Context, maxBytes int, wait time.Duration) ([][]byte, error) {
	if maxBytes < 256 {
		maxBytes = 256
	}
	var batch [][]byte
	total := 0

	// Try immediate non-blocking ctrlCh first so ACKs/OpenOKs never wait behind bulk data.
	var first queuedPacket
	gotFirst := false
	select {
	case first = <-s.ctrlCh:
		gotFirst = true
	default:
	}

	if !gotFirst {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-s.closedCh:
			return nil, ErrSessionClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		case first = <-s.ctrlCh:
			gotFirst = true
		case first = <-s.sendCh:
			gotFirst = true
		case <-timer.C:
			return nil, nil
		}
	}

	s.markDispatched(first.msgID)
	batch = append(batch, first.wire)
	total += len(first.wire)

	// Greedily collect additional queued packets (ctrlCh first, then sendCh) within maxBytes.
	for total < maxBytes {
		select {
		case pkt := <-s.ctrlCh:
			if total+len(pkt.wire) > maxBytes {
				select {
				case s.ctrlCh <- pkt:
				default:
				}
				return batch, nil
			}
			s.markDispatched(pkt.msgID)
			batch = append(batch, pkt.wire)
			total += len(pkt.wire)
			continue
		default:
		}

		select {
		case pkt := <-s.sendCh:
			if total+len(pkt.wire) > maxBytes {
				select {
				case s.sendCh <- pkt:
				default:
				}
				return batch, nil
			}
			s.markDispatched(pkt.msgID)
			batch = append(batch, pkt.wire)
			total += len(pkt.wire)
		default:
			return batch, nil
		}
	}
	return batch, nil
}

// IngestWirePacket authenticates, decrypts, and dispatches an incoming wire packet from ANY carrier.
func (s *Session) IngestWirePacket(wire []byte) error {
	_, _, err := s.IngestWirePacketDetailed(wire)
	return err
}

// IngestWirePacketDetailed authenticates, decrypts, and dispatches an incoming wire packet,
// returning (accepted=true, isReplay=false, err=nil) ONLY for genuine, non-replayed packets.
// Transports such as UDPCPSServer MUST verify accepted && !isReplay before updating peer return addresses!
func (s *Session) IngestWirePacketDetailed(wire []byte) (accepted bool, isReplay bool, err error) {
	plain, seq, _, flags, err := s.cipher.OpenPacket(wire)
	if err != nil {
		if errors.Is(err, mcrypto.ErrReplayDetected) {
			// Duplicate from retransmission or multi-carrier overlap: ACK again (non-blocking) and ignore cleanly.
			_ = s.enqueueControl(false, Frame{Type: FrameAck, SeqOrOffset: seq})
			return false, true, nil
		}
		return false, false, err
	}

	s.packetsRecv.Add(1)
	s.bytesRecv.Add(uint64(len(wire)))
	s.Touch()

	frames, err := UnmarshalFrames(plain)
	if err != nil {
		return false, false, err
	}

	if flags&0x01 != 0 {
		// Acknowledge reliable packet via non-blocking high-priority ctrlCh.
		_ = s.enqueueControl(false, Frame{Type: FrameAck, SeqOrOffset: seq})
	}

	for _, f := range frames {
		switch f.Type {
		case FrameAck:
			s.ackSeq(f.SeqOrOffset)

		case FrameChaff:
			// Cover traffic / dynamic padding — silently discarded after AEAD verification.

		case FrameMorphUpdate:
			pol, pErr := shaper.UnmarshalPolicy(f.Payload)
			if pErr == nil {
				s.UpdatePolicy(pol)
				s.policyUpdates.Add(1)
				s.cbMu.RLock()
				cb := s.OnPolicyUpdate
				s.cbMu.RUnlock()
				if cb != nil {
					cb(pol)
				}
			}

		case FrameRekey:
			s.refreshCodec()

		case FramePing:
			_ = s.enqueueControl(false, Frame{Type: FramePong, SeqOrOffset: f.SeqOrOffset})

		case FramePong:

		case FrameDatagram:
			s.cbMu.RLock()
			cb := s.OnDatagram
			s.cbMu.RUnlock()
			if cb != nil {
				target, data, dErr := DecodeDatagramPayload(f.Payload)
				if dErr == nil {
					cb(target, data)
				}
			}

		case FrameStreamOpen:
			target := string(f.Payload)
			st := s.getOrCreateStream(f.StreamID, target, true)
			_ = s.enqueueControl(true, Frame{Type: FrameStreamOpenOK, StreamID: f.StreamID})
			if st != nil {
				select {
				case s.acceptCh <- st:
				case <-s.closedCh:
				default:
					// Protect IngestWirePacket from blocking if accept queue is full.
					go func(stream *Stream) {
						select {
						case s.acceptCh <- stream:
						case <-s.closedCh:
						}
					}(st)
				}
			}

		case FrameStreamOpenOK:
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if st != nil {
				st.markOpened(nil)
			}

		case FrameStreamOpenErr:
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			delete(s.streams, f.StreamID)
			s.streamMu.Unlock()
			if st != nil {
				st.markOpened(errors.New(string(f.Payload)))
				st.forceClose()
			}

		case FrameStreamData:
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if st != nil {
				st.deliver(f.SeqOrOffset, f.Payload)
			}

		case FrameStreamClose:
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if st != nil {
				st.deliverEOF(f.SeqOrOffset)
			}

		case FrameSessionClose:
			s.cbMu.RLock()
			cb := s.OnSessionClose
			s.cbMu.RUnlock()
			if cb != nil {
				go cb()
			}
			_ = s.Close()

		case FrameASNReport:
			s.cbMu.RLock()
			cb := s.OnASNReport
			s.cbMu.RUnlock()
			if cb != nil {
				go cb(f.Payload)
			}

		case FrameMigrateHint:
			s.cbMu.RLock()
			cb := s.OnMigrateHint
			s.cbMu.RUnlock()
			if cb != nil {
				go cb(f.Payload)
			}
		}
	}
	return true, false, nil
}

func (s *Session) getOrCreateStream(id uint32, target string, remoteInitiated bool) *Stream {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if _, exists := s.streams[id]; exists {
		return nil // Duplicate Open from retransmit; already accepted.
	}
	st := newStream(s, id, target, remoteInitiated)
	s.streams[id] = st
	return st
}

// SendStreamOpenError rejects an incoming stream (e.g. blocked by SSRF policy) with an explicit error frame.
func (s *Session) SendStreamOpenError(streamID uint32, reason string) error {
	s.removeStream(streamID)
	return s.enqueueControl(true, Frame{
		Type:     FrameStreamOpenErr,
		StreamID: streamID,
		Payload:  []byte(reason),
	})
}

// OpenStream opens a multiplexed reliable stream inside the SCL session to targetAddr ("host:port").
func (s *Session) OpenStream(ctx context.Context, targetAddr string) (*Stream, error) {
	s.streamMu.Lock()
	id := s.nextStreamID
	s.nextStreamID += 2
	st := newStream(s, id, targetAddr, false)
	s.streams[id] = st
	s.streamMu.Unlock()

	if err := s.enqueueFrames(true, Frame{
		Type:     FrameStreamOpen,
		StreamID: id,
		Payload:  []byte(targetAddr),
	}); err != nil {
		s.removeStream(id)
		return nil, err
	}

	select {
	case err := <-st.openDone:
		if err != nil {
			s.removeStream(id)
			return nil, err
		}
		return st, nil
	case <-ctx.Done():
		s.removeStream(id)
		return nil, ctx.Err()
	case <-s.closedCh:
		s.removeStream(id)
		return nil, ErrSessionClosed
	}
}

// AcceptStream waits for the next peer-initiated stream (used by the MIRAGE server gateway).
func (s *Session) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case st := <-s.acceptCh:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closedCh:
		return nil, ErrSessionClosed
	}
}

func (s *Session) removeStream(id uint32) {
	s.streamMu.Lock()
	delete(s.streams, id)
	s.streamMu.Unlock()
}

// Stream is a reliable, byte-ordered, socket-independent full-duplex stream multiplexed over SCL.
type Stream struct {
	session *Session
	ID      uint32
	Target  string

	openOnce sync.Once
	openDone chan error

	writeMu     sync.Mutex
	writeOffset uint64
	writeClosed bool

	readMu      sync.Mutex
	readCond    *sync.Cond
	readOffset  uint64
	pending     map[uint64][]byte // Out-of-order byte-offset reorder buffer
	readyBuf    []byte
	eofReceived bool
	eofOffset   uint64
	closed      bool
}

func newStream(s *Session, id uint32, target string, opened bool) *Stream {
	st := &Stream{
		session:  s,
		ID:       id,
		Target:   target,
		openDone: make(chan error, 1),
		pending:  make(map[uint64][]byte),
	}
	st.readCond = sync.NewCond(&st.readMu)
	if opened {
		st.markOpened(nil)
	}
	return st
}

func (st *Stream) markOpened(err error) {
	st.openOnce.Do(func() {
		st.openDone <- err
		close(st.openDone)
	})
}

func (st *Stream) deliver(offset uint64, data []byte) {
	st.readMu.Lock()
	defer st.readMu.Unlock()
	if st.closed || len(data) == 0 {
		return
	}
	// Discard already-consumed overlapping prefix (handles duplicate retransmissions cleanly).
	if offset+uint64(len(data)) <= st.readOffset {
		return
	}
	if offset < st.readOffset {
		skip := st.readOffset - offset
		data = data[skip:]
		offset = st.readOffset
	}
	if _, dup := st.pending[offset]; !dup {
		cp := make([]byte, len(data))
		copy(cp, data)
		st.pending[offset] = cp
	}
	// Drain contiguous segments into readyBuf.
	for {
		chunk, ok := st.pending[st.readOffset]
		if !ok {
			break
		}
		delete(st.pending, st.readOffset)
		st.readyBuf = append(st.readyBuf, chunk...)
		st.readOffset += uint64(len(chunk))
	}
	st.readCond.Broadcast()
}

func (st *Stream) deliverEOF(eofOff uint64) {
	st.readMu.Lock()
	st.eofReceived = true
	st.eofOffset = eofOff
	st.readCond.Broadcast()
	st.readMu.Unlock()
}

func (st *Stream) forceClose() {
	st.readMu.Lock()
	st.closed = true
	st.readCond.Broadcast()
	st.readMu.Unlock()
}

// Read implements io.Reader with strict byte ordering across ephemeral carrier handovers.
func (st *Stream) Read(p []byte) (int, error) {
	st.readMu.Lock()
	defer st.readMu.Unlock()
	for len(st.readyBuf) == 0 {
		if st.closed {
			return 0, io.EOF
		}
		if st.eofReceived && st.readOffset >= st.eofOffset {
			return 0, io.EOF
		}
		st.readCond.Wait()
	}
	n := copy(p, st.readyBuf)
	st.readyBuf = st.readyBuf[n:]
	return n, nil
}

// Write implements io.Writer, slicing payloads through the dynamic anti-TLS-in-TLS shaper.
func (st *Stream) Write(p []byte) (int, error) {
	st.writeMu.Lock()
	defer st.writeMu.Unlock()
	if st.writeClosed {
		return 0, ErrStreamClosed
	}

	written := 0
	for len(p) > 0 {
		step := len(p)
		if step > MaxChunkPayload {
			step = MaxChunkPayload
		}
		piece := p[:step]
		p = p[step:]

		pktIdx := int(st.session.packetCounter.Add(1) - 1)
		shaped := st.session.shaper.Shape(pktIdx, piece)
		for _, ch := range shaped {
			if ch.Delay > 0 {
				time.Sleep(ch.Delay)
			}
			frames := []Frame{{
				Type:        FrameStreamData,
				StreamID:    st.ID,
				SeqOrOffset: st.writeOffset,
				Payload:     ch.Payload,
			}}
			if ch.ChaffLen > 0 {
				chaff := make([]byte, ch.ChaffLen)
				_, _ = rand.Read(chaff)
				frames = append(frames, Frame{
					Type:    FrameChaff,
					Payload: chaff,
				})
			}
			if err := st.session.enqueueFrames(true, frames...); err != nil {
				return written, err
			}
			st.writeOffset += uint64(len(ch.Payload))
			written += len(ch.Payload)
		}
	}
	return written, nil
}

// CloseWrite sends an ordered FIN for the write half while still allowing reads.
func (st *Stream) CloseWrite() error {
	st.writeMu.Lock()
	if st.writeClosed {
		st.writeMu.Unlock()
		return nil
	}
	st.writeClosed = true
	off := st.writeOffset
	st.writeMu.Unlock()

	return st.session.enqueueFrames(true, Frame{
		Type:        FrameStreamClose,
		StreamID:    st.ID,
		SeqOrOffset: off,
	})
}

func (st *Stream) Close() error {
	_ = st.CloseWrite()
	st.forceClose()
	st.session.removeStream(st.ID)
	return nil
}
