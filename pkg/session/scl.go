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
	MaxChunkPayload     = 2800
	sendQueueCapacity   = 256
	sessionDataWindow   = 96
	streamDataWindow    = 48
	streamReceiveWindow = 256 << 10
	streamCreditStep    = 32 << 10
	ctrlQueueCapacity   = 4096
	retransmitEvery     = 200 * time.Millisecond
	retransmitRTO       = 800 * time.Millisecond
	maxRetransmits      = 12
)

var (
	ErrSessionClosed     = errors.New("mirage/session: session closed")
	ErrStreamClosed      = errors.New("mirage/session: stream closed")
	ErrDeliveryTimeout   = errors.New("mirage/session: delivery timed out")
	ErrOutboundQueueFull = errors.New("mirage/session: outbound control queue full")
)

type queuedPacket struct {
	msgID uint64
	plain []byte
	retry bool
}

type inFlightPacket struct {
	plain       []byte
	seqs        []uint64
	sentAt      time.Time
	retryQueued bool
	retries     int
	stream      *Stream // Holds one stream and one session flight slot until ACK or terminal error.
}

// Stats holds real-time counters for observability and adaptive scheduling.
type Stats struct {
	PacketsSent     uint64
	PacketsRecv     uint64
	BytesSent       uint64
	BytesRecv       uint64
	Retransmissions uint64
	ActiveStreams   int
	PolicyUpdates   uint64
	Epoch           uint16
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
	retryCh   chan queuedPacket
	popMu     sync.Mutex
	ctrlHead  *queuedPacket
	dataHead  *queuedPacket
	retryHead *queuedPacket
	dataSlots chan struct{}
	retryBase atomic.Int64

	activityMu sync.Mutex
	activityCh chan struct{}
	inflightM  sync.Mutex
	nextMsgID  uint64
	inflight   map[uint64]*inFlightPacket // msgID -> inFlightPacket
	seqToMsg   map[uint64]uint64          // wireSeq -> msgID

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
	packetsSent    atomic.Uint64
	packetsRecv    atomic.Uint64
	bytesSent      atomic.Uint64
	bytesRecv      atomic.Uint64
	retransmits    atomic.Uint64
	policyUpdates  atomic.Uint64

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
		retryCh:      make(chan queuedPacket, sessionDataWindow),
		dataSlots:    make(chan struct{}, sessionDataWindow),
		activityCh:   make(chan struct{}),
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

func (s *Session) activitySignal() <-chan struct{} {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	return s.activityCh
}

func (s *Session) notifyActivity() {
	s.activityMu.Lock()
	close(s.activityCh)
	s.activityCh = make(chan struct{})
	s.activityMu.Unlock()
}

// WaitActivity blocks until outbound data/stream activity arrives, maxWait elapses, or ctx/session closes.
// Returns true if woken by real activity, false on idle timeout.
func (s *Session) WaitActivity(ctx context.Context, maxWait time.Duration) bool {
	signal := s.activitySignal()
	if s.HasPendingOutbound() || s.HasActiveStreams() {
		return true
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-signal:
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
			st.forceCloseWithError(ErrSessionClosed)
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

// UsePullTransport allows a long-poll, its round trip and the following ACK exchange
// to complete before retransmitting. UDP retains the shorter default RTO.
func (s *Session) UsePullTransport() {
	s.retryBase.Store(int64(2 * time.Second))
}

func (s *Session) enqueueFrames(requiresAck bool, frames ...Frame) error {
	return s.enqueuePacket(requiresAck, false, nil, frames...)
}

// Control can be produced inside IngestWirePacket: never wait for queue capacity here.
func (s *Session) enqueueControl(requiresAck bool, frames ...Frame) error {
	return s.enqueuePacket(requiresAck, true, nil, frames...)
}

func (s *Session) enqueuePacket(requiresAck bool, control bool, stream *Stream, frames ...Frame) error {
	select {
	case <-s.closedCh:
		return ErrSessionClosed
	default:
	}

	plain, err := MarshalFrames(frames...)
	if err != nil {
		return err
	}
	var streamClosed <-chan struct{}
	if stream != nil {
		streamClosed = stream.done
		select {
		case <-s.closedCh:
			return ErrSessionClosed
		case <-streamClosed:
			return ErrStreamClosed
		case stream.dataSlots <- struct{}{}:
		}
		select {
		case <-s.closedCh:
			<-stream.dataSlots
			return ErrSessionClosed
		case <-streamClosed:
			<-stream.dataSlots
			return ErrStreamClosed
		case s.dataSlots <- struct{}{}:
		}
	}

	qp := queuedPacket{plain: plain}
	if requiresAck {
		s.inflightM.Lock()
		s.nextMsgID++
		qp.msgID = s.nextMsgID
		s.inflight[qp.msgID] = &inFlightPacket{plain: plain, stream: stream}
		s.inflightM.Unlock()
	}
	drop := func() {
		if qp.msgID != 0 {
			s.inflightM.Lock()
			s.finishPacketLocked(qp.msgID)
			s.inflightM.Unlock()
		}
	}

	if control {
		select {
		case s.ctrlCh <- qp:
		case <-s.closedCh:
			drop()
			return ErrSessionClosed
		default:
			drop()
			return ErrOutboundQueueFull
		}
	} else {
		select {
		case s.sendCh <- qp:
		case <-s.closedCh:
			drop()
			return ErrSessionClosed
		case <-streamClosed:
			drop()
			return ErrStreamClosed
		}
	}
	s.notifyActivity()
	return nil
}

// finishPacketLocked removes every attempt from the ACK index and returns the flight credit.
func (s *Session) finishPacketLocked(mid uint64) *inFlightPacket {
	pkt := s.inflight[mid]
	if pkt == nil {
		return nil
	}
	for _, seq := range pkt.seqs {
		delete(s.seqToMsg, seq)
	}
	delete(s.inflight, mid)
	if pkt.stream != nil {
		<-pkt.stream.dataSlots
		<-s.dataSlots
	}
	return pkt
}

func (s *Session) ackSeq(seq uint64) {
	s.inflightM.Lock()
	if mid, ok := s.seqToMsg[seq]; ok {
		s.finishPacketLocked(mid)
	}
	s.inflightM.Unlock()
}

func (s *Session) retransmitLoop() {
	ticker := time.NewTicker(retransmitEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case now := <-ticker.C:
			base := time.Duration(s.retryBase.Load())
			if base == 0 {
				base = retransmitRTO
			}
			var wake bool
			var failed []*Stream
			s.inflightM.Lock()
			for mid, pkt := range s.inflight {
				if pkt.sentAt.IsZero() || pkt.retryQueued || now.Sub(pkt.sentAt) < base<<min(pkt.retries, 2) {
					continue
				}
				if pkt.retries >= maxRetransmits {
					s.finishPacketLocked(mid)
					if pkt.stream != nil {
						failed = append(failed, pkt.stream)
					}
					continue
				}
				select {
				case s.retryCh <- queuedPacket{msgID: mid, plain: pkt.plain, retry: true}:
					pkt.retryQueued = true
					wake = true
				default:
					// Queue is full: try again on the next tick, without consuming an attempt.
				}
			}
			s.inflightM.Unlock()
			for _, stream := range failed {
				stream.forceCloseWithError(ErrDeliveryTimeout)
			}
			if wake {
				s.notifyActivity()
			}
		}
	}
}

// HasPendingOutbound reports whether there are packets ready to be drained by a carrier.
func (s *Session) HasPendingOutbound() bool {
	s.popMu.Lock()
	defer s.popMu.Unlock()
	return s.ctrlHead != nil || s.retryHead != nil || s.dataHead != nil ||
		len(s.ctrlCh) > 0 || len(s.retryCh) > 0 || len(s.sendCh) > 0
}

func peekPacket(head **queuedPacket, queue <-chan queuedPacket) *queuedPacket {
	if *head == nil {
		select {
		case q := <-queue:
			*head = &q
		default:
		}
	}
	return *head
}

func (s *Session) sealOutbound(q *queuedPacket) ([]byte, error) {
	flags := byte(0)
	if q.msgID != 0 {
		flags = 0x01
		s.inflightM.Lock()
		defer s.inflightM.Unlock()
	}
	var pkt *inFlightPacket
	if q.msgID != 0 {
		pkt = s.inflight[q.msgID]
		if pkt == nil {
			return nil, nil // A queued retry was ACKed by another carrier in the meantime.
		}
	}
	wire, seq, err := s.cipher.SealPacket(flags, q.plain)
	if err != nil {
		if pkt != nil {
			if q.retry {
				pkt.retryQueued = false
			} else {
				s.finishPacketLocked(q.msgID)
			}
		}
		return nil, err
	}
	if pkt != nil {
		pkt.seqs = append(pkt.seqs, seq)
		s.seqToMsg[seq] = q.msgID
		pkt.sentAt = time.Now()
		pkt.retryQueued = false
		if q.retry {
			pkt.retries++
			s.retransmits.Add(1)
		}
	}
	s.packetsSent.Add(1)
	s.bytesSent.Add(uint64(len(wire)))
	s.Touch()
	return wire, nil
}

func (s *Session) takeOutbound(maxBytes int) ([][]byte, error) {
	s.popMu.Lock()
	defer s.popMu.Unlock()
	var batch [][]byte
	total := 0
	for total < maxBytes {
		head := &s.ctrlHead
		q := peekPacket(head, s.ctrlCh)
		if q == nil {
			head = &s.retryHead
			q = peekPacket(head, s.retryCh)
		}
		if q == nil {
			head = &s.dataHead
			q = peekPacket(head, s.sendCh)
		}
		if q == nil {
			break
		}
		// Keep the packet at the head for the next pull. Moving it to the tail
		// introduces a gap at the byte offset where this response ends.
		size := len(q.plain) + mcrypto.WireOverhead + 2 // carrier batch length prefix
		if total > 0 && total+size > maxBytes {
			break
		}
		wire, err := s.sealOutbound(q)
		*head = nil
		if err != nil {
			if len(batch) > 0 {
				return batch, nil
			}
			return nil, err
		}
		if wire == nil {
			continue
		}
		batch = append(batch, wire)
		total += size
	}
	return batch, nil
}

// PopOutboundBatch assigns fresh packet sequence numbers in dispatch order, not
// enqueue order, so priority control packets cannot age an entire queued burst
// out of the replay window. The first packet may exceed a tiny budget to ensure progress.
func (s *Session) PopOutboundBatch(ctx context.Context, maxBytes int, wait time.Duration) ([][]byte, error) {
	maxBytes = max(maxBytes, 256)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-s.closedCh:
			return nil, ErrSessionClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		signal := s.activitySignal()
		if batch, err := s.takeOutbound(maxBytes); len(batch) > 0 || err != nil {
			return batch, err
		}
		select {
		case <-s.closedCh:
			return nil, ErrSessionClosed
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, nil
		case <-signal:
		}
	}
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
			// ReplayDetected also includes sequences older than the receive window.
			// Never acknowledge one as delivered: the sender can retry with a fresh sequence.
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

	delivered := true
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
			if st != nil {
				st.updatePeerCredit(f.SeqOrOffset)
				select {
				case s.acceptCh <- st:
				case <-s.closedCh:
					st.forceClose()
					return false, false, ErrSessionClosed
				default:
					st.forceClose()
					_ = s.SendStreamOpenError(f.StreamID, "too many pending streams")
					continue
				}
			}
			_ = s.enqueueControl(true, Frame{
				Type: FrameStreamOpenOK, StreamID: f.StreamID, SeqOrOffset: streamReceiveWindow,
			})

		case FrameStreamOpenOK:
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if st != nil {
				st.updatePeerCredit(f.SeqOrOffset)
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
				delivered = st.deliver(f.SeqOrOffset, f.Payload) && delivered
			}

		case FrameStreamWindow:
			s.streamMu.Lock()
			st := s.streams[f.StreamID]
			s.streamMu.Unlock()
			if st != nil {
				st.updatePeerCredit(f.SeqOrOffset)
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
	if delivered && flags&0x01 != 0 {
		_ = s.enqueueControl(false, Frame{Type: FrameAck, SeqOrOffset: seq})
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

	if err := s.enqueueControl(true, Frame{
		Type:        FrameStreamOpen,
		StreamID:    id,
		SeqOrOffset: streamReceiveWindow,
		Payload:     []byte(targetAddr),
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
	dataSlots   chan struct{}
	done        chan struct{}

	creditMu   sync.Mutex
	peerCredit uint64 // zero means a peer without the stream-credit extension
	creditCh   chan struct{}

	readMu      sync.Mutex
	readCond    *sync.Cond
	readOffset  uint64
	consumed    uint64
	lastWindow  uint64
	pendingSize int
	pending     map[uint64][]byte // Out-of-order byte-offset reorder buffer
	readyBuf    []byte
	eofReceived bool
	eofOffset   uint64
	closed      bool
	closeErr    error
}

func newStream(s *Session, id uint32, target string, opened bool) *Stream {
	st := &Stream{
		session:   s,
		ID:        id,
		Target:    target,
		openDone:  make(chan error, 1),
		pending:   make(map[uint64][]byte),
		done:      make(chan struct{}),
		dataSlots: make(chan struct{}, streamDataWindow),
		creditCh:  make(chan struct{}),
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

func (st *Stream) updatePeerCredit(limit uint64) {
	st.creditMu.Lock()
	if limit > st.peerCredit {
		st.peerCredit = limit
		close(st.creditCh)
		st.creditCh = make(chan struct{})
	}
	st.creditMu.Unlock()
}

// waitCredit returns how many bytes the peer has space for. Reliable
// FrameStreamWindow updates acknowledge application reads, not just receipt by a carrier.
func (st *Stream) waitCredit(want int) (int, error) {
	for {
		select {
		case <-st.done:
			return 0, ErrStreamClosed
		case <-st.session.Closed():
			return 0, ErrSessionClosed
		default:
		}
		st.creditMu.Lock()
		limit, changed := st.peerCredit, st.creditCh
		st.creditMu.Unlock()
		if limit == 0 {
			return want, nil
		}
		if limit > st.writeOffset {
			return int(min(uint64(want), limit-st.writeOffset)), nil
		}
		select {
		case <-st.done:
			return 0, ErrStreamClosed
		case <-st.session.Closed():
			return 0, ErrSessionClosed
		case <-changed:
		}
	}
}

func (st *Stream) deliver(offset uint64, data []byte) bool {
	st.readMu.Lock()
	defer st.readMu.Unlock()
	if st.closed || len(data) == 0 {
		return true
	}
	end := offset + uint64(len(data))
	if end < offset {
		return false
	}
	// Discard already-buffered ranges when a retry repeats an accepted frame.
	if end <= st.readOffset {
		return true
	}
	if offset < st.readOffset {
		skip := st.readOffset - offset
		data = data[skip:]
		offset = st.readOffset
	}
	if _, dup := st.pending[offset]; !dup {
		// Also bound legacy or malformed peer traffic; do not ACK an unbuffered range.
		if end-st.consumed > streamReceiveWindow ||
			st.pendingSize+len(st.readyBuf)+len(data) > streamReceiveWindow {
			return false
		}
		st.pending[offset] = append([]byte(nil), data...)
		st.pendingSize += len(data)
	}
	// Drain contiguous segments into readyBuf.
	for {
		chunk, ok := st.pending[st.readOffset]
		if !ok {
			break
		}
		delete(st.pending, st.readOffset)
		st.pendingSize -= len(chunk)
		st.readyBuf = append(st.readyBuf, chunk...)
		st.readOffset += uint64(len(chunk))
	}
	st.readCond.Broadcast()
	return true
}

func (st *Stream) deliverEOF(eofOff uint64) {
	st.readMu.Lock()
	st.eofReceived = true
	st.eofOffset = eofOff
	st.readCond.Broadcast()
	st.readMu.Unlock()
}

func (st *Stream) forceClose() {
	st.forceCloseWithError(io.EOF)
}

func (st *Stream) forceCloseWithError(err error) {
	st.readMu.Lock()
	if !st.closed {
		st.closed = true
		st.closeErr = err
		close(st.done)
		st.readCond.Broadcast()
	}
	st.readMu.Unlock()
}

// Read implements io.Reader with strict byte ordering across ephemeral carrier handovers.
func (st *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	st.readMu.Lock()
	for len(st.readyBuf) == 0 {
		if st.closed {
			err := st.closeErr
			st.readMu.Unlock()
			return 0, err
		}
		if st.eofReceived && st.readOffset >= st.eofOffset {
			st.readMu.Unlock()
			return 0, io.EOF
		}
		st.readCond.Wait()
	}
	n := copy(p, st.readyBuf)
	st.readyBuf = st.readyBuf[n:]
	st.consumed += uint64(n)
	consumed := st.consumed
	report := consumed-st.lastWindow >= streamCreditStep
	if report {
		st.lastWindow = consumed
	}
	st.readMu.Unlock()
	st.creditMu.Lock()
	supported := st.peerCredit != 0
	st.creditMu.Unlock()
	if supported && report {
		if err := st.session.enqueueControl(true, Frame{
			Type: FrameStreamWindow, StreamID: st.ID, SeqOrOffset: consumed + streamReceiveWindow,
		}); err != nil {
			st.readMu.Lock()
			if st.lastWindow == consumed {
				st.lastWindow = consumed - streamCreditStep
			}
			st.readMu.Unlock()
		}
	}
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
		step, err := st.waitCredit(min(len(p), MaxChunkPayload))
		if err != nil {
			return written, err
		}
		piece := p[:step]
		p = p[step:]

		pktIdx := int(st.session.packetCounter.Add(1) - 1)
		shaped := st.session.shaper.Shape(pktIdx, piece)
		for _, ch := range shaped {
			if ch.Delay > 0 {
				timer := time.NewTimer(ch.Delay)
				select {
				case <-timer.C:
				case <-st.done:
					timer.Stop()
					return written, ErrStreamClosed
				case <-st.session.Closed():
					timer.Stop()
					return written, ErrSessionClosed
				}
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
			if err := st.session.enqueuePacket(true, false, st, frames...); err != nil {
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
	st.forceClose()
	_ = st.CloseWrite()
	st.session.removeStream(st.ID)
	return nil
}
