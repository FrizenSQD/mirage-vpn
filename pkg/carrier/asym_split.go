package carrier

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	mcrypto "github.com/mirage-vpn/mirage/pkg/crypto"
	"github.com/mirage-vpn/mirage/pkg/desync"
	"github.com/mirage-vpn/mirage/pkg/entropy"
	"github.com/mirage-vpn/mirage/pkg/session"
)

// AsymSplitClient implements XHTTP-style asymmetric uplink/downlink separation on top of MIRAGE SCL:
//   - Uplink (POST _m_t=u) flows exclusively through UplinkAddr
//   - Downlink (GET _m_t=p) flows exclusively through DownlinkAddr
// Includes event-driven idle sleep so zero polling connections occur when no streams are active.
type AsymSplitClient struct {
	Uplink           *Sub16KHTTPClient
	Downlink         *Sub16KHTTPClient
	OnSessionExpired func(expired *session.Session)
}

func NewAsymSplitClient(uplinkAddr, downlinkAddr, decoyHost string, pub *mcrypto.PublicBundle, circular *desync.AutoCircular) *AsymSplitClient {
	return &AsymSplitClient{
		Uplink:   NewSub16KHTTPClient(uplinkAddr, decoyHost, pub, circular),
		Downlink: NewSub16KHTTPClient(downlinkAddr, decoyHost, pub, circular),
	}
}

func (a *AsymSplitClient) Handshake(ctx context.Context) (*session.Session, error) {
	return a.Uplink.Handshake(ctx)
}

func (a *AsymSplitClient) Run(ctx context.Context, sess *session.Session, upWorkers, downWorkers int) {
	if upWorkers <= 0 {
		upWorkers = 2
	}
	if downWorkers <= 0 {
		downWorkers = 2
	}
	var wg sync.WaitGroup

	// Uplink-only workers -> UplinkAddr.
	for i := 0; i < upWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-sess.Closed():
					return
				default:
				}
				if !sess.HasPendingOutbound() && !sess.HasActiveStreams() {
					if !sess.WaitActivity(ctx, 30*time.Second) {
						continue
					}
				}
				pol := sess.Policy()
				entMode := pol.Entropy
				if !a.Uplink.usesTLS() && entMode == entropy.ModeRaw {
					entMode = entropy.ModeBalanced
				}
				budget := pol.NextCarrierBudget()
				maxRawUp := int(float64(budget-httpHeaderEst) / entropyExpansionFactor(entMode))
				if maxRawUp < 512 {
					maxRawUp = 512
				}
				batch, err := sess.PopOutboundBatch(ctx, maxRawUp, 60*time.Millisecond)
				if err != nil {
					return
				}
				if len(batch) == 0 {
					continue
				}
				body := sess.Codec().Encode(entMode, PackBatch(batch))
				_, _, _, uErr := a.Uplink.doSingleRequest(ctx, a.Uplink.ServerAddr, 'u', sess.ID, entMode, 512, body)
				if errors.Is(uErr, ErrSessionExpired) {
					if a.OnSessionExpired != nil {
						go a.OnSessionExpired(sess)
					}
					return
				}
			}
		}()
	}

	// Downlink-only workers -> DownlinkAddr.
	for i := 0; i < downWorkers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			moreHint := false
			for {
				select {
				case <-ctx.Done():
					return
				case <-sess.Closed():
					return
				default:
				}
				if !sess.HasActiveStreams() && !moreHint {
					if !sess.WaitActivity(ctx, 30*time.Second) {
						continue
					}
				}
				if id > 0 && !moreHint {
					time.Sleep(50 * time.Millisecond)
					if !sess.HasActiveStreams() {
						continue
					}
				}
				pol := sess.Policy()
				entMode := pol.Entropy
				if !a.Downlink.usesTLS() && entMode == entropy.ModeRaw {
					entMode = entropy.ModeBalanced
				}
				budget := pol.NextCarrierBudget()
				maxDown := budget - httpHeaderEst
				if maxDown < 1024 {
					maxDown = 1024
				}
				if maxDown > 11800 {
					maxDown = 11800
				}
				respBody, hasMore, _, err := a.Downlink.doSingleRequest(ctx, a.Downlink.ServerAddr, 'p', sess.ID, entMode, uint16(maxDown), nil)
				if errors.Is(err, ErrSessionExpired) {
					if a.OnSessionExpired != nil {
						go a.OnSessionExpired(sess)
					}
					return
				}
				if err != nil {
					moreHint = false
					time.Sleep(50 * time.Millisecond)
					continue
				}
				moreHint = hasMore
				if len(respBody) > 0 && !bytes.HasPrefix(respBody, []byte(`{"status":`)) {
					packed, decErr := sess.Codec().Decode(entMode, respBody)
					if decErr == nil {
						pkts, uErr := UnpackBatch(packed)
						if uErr == nil {
							for _, pkt := range pkts {
								_ = sess.IngestWirePacket(pkt)
							}
						}
					}
				}
			}
		}(i)
	}

	wg.Wait()
}
