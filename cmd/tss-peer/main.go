// Command tss-peer plays one party of a keygen, a signing or a resharing over
// stdin/stdout, so another implementation of the protocols (tsslib-rs) can be
// tested against this one. It builds its party the way a WalletSign drone
// does.
//
// The first line on stdin describes the session, plus the party's share when
// the operation needs one:
//
//	{"op": "reshare" (default) | "keygen" | "sign",
//	 "protocol": "frost" | "dkls23",
//	 "wire": 1 | 2 (FROST only; absent: both run side by side),
//	 "name": {...this party...},
//
//	 reshare: "old_peers": [...], "new_peers": [...],
//	          "old_partycount": 2, "new_partycount": 3,
//	          "old_threshold": 1, "new_threshold": 1, "share": "<key JSON>"
//	 keygen:  "peers": [...], "threshold": 1
//	 sign:    "peers": [...], "threshold": 1, "digest": "<hex>",
//	          "share": "<key JSON>"}
//
// Every following line is a tss.JsonMessage for this party. Every line on
// stdout is a tss.JsonMessage this party sends, until a final
// {"type":"tss-peer:done","data":{...}} or {"type":"tss-peer:error","data":"…"}.
// The done data is {"pubkey": hex} after a keygen and {"signature": hex}
// after a signing.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/KarpelesLab/tss-lib/v2/crypto/frost"
	"github.com/KarpelesLab/tss-lib/v2/dklstss"
	"github.com/KarpelesLab/tss-lib/v2/frosttss"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

type initMsg struct {
	OldPeers      tss.SortedPartyIDs `json:"old_peers"`
	NewPeers      tss.SortedPartyIDs `json:"new_peers"`
	Name          *tss.PartyID       `json:"name"`
	OldPartycount int                `json:"old_partycount"`
	NewPartycount int                `json:"new_partycount"`
	OldThreshold  int                `json:"old_threshold"`
	NewThreshold  int                `json:"new_threshold"`
	Op            string             `json:"op"`
	Peers         tss.SortedPartyIDs `json:"peers"`
	Threshold     int                `json:"threshold"`
	Digest        string             `json:"digest"`
	Protocol      string             `json:"protocol"`
	Wire          int                `json:"wire"`
	Share         string             `json:"share"`
}

// broker sends this party's messages to stdout and hands the ones read from
// stdin to the protocol.
type broker struct {
	self *big.Int
	out  *json.Encoder

	mu       sync.Mutex
	handlers map[string]tss.MessageReceiver
	pending  map[string][]*tss.JsonMessage
}

func (b *broker) Connect(typ string, dest tss.MessageReceiver) {
	b.mu.Lock()
	b.handlers[typ] = dest
	queued := b.pending[typ]
	delete(b.pending, typ)
	b.mu.Unlock()
	for _, m := range queued {
		_ = dest.Receive(m)
	}
}

func (b *broker) Receive(msg *tss.JsonMessage) error {
	toSelf := msg.To != nil && msg.To.KeyInt().Cmp(b.self) == 0
	fromSelf := msg.From != nil && msg.From.KeyInt().Cmp(b.self) == 0
	if fromSelf && !toSelf {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.out.Encode(msg)
	}
	b.mu.Lock()
	h, ok := b.handlers[msg.Type]
	if !ok {
		b.pending[msg.Type] = append(b.pending[msg.Type], msg)
	}
	b.mu.Unlock()
	if os.Getenv("TSS_PEER_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "peer dispatch %s handler=%v\n", msg.Type, ok)
	}
	if !ok {
		return nil
	}
	err := h.Receive(msg)
	if os.Getenv("TSS_PEER_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "peer dispatched %s err=%v\n", msg.Type, err)
	}
	return err
}

func (b *broker) say(typ string, data any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_ = b.out.Encode(map[string]any{"type": typ, "data": data})
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	b := &broker{
		out:      json.NewEncoder(os.Stdout),
		handlers: make(map[string]tss.MessageReceiver),
		pending:  make(map[string][]*tss.JsonMessage),
	}
	fail := func(err error) {
		b.say("tss-peer:error", err.Error())
		os.Exit(1)
	}

	line, err := in.ReadBytes('\n')
	if err != nil {
		fail(fmt.Errorf("read init: %w", err))
	}
	var p initMsg
	if err := json.Unmarshal(line, &p); err != nil {
		fail(fmt.Errorf("parse init: %w", err))
	}
	if p.Name == nil {
		fail(fmt.Errorf("init has no name"))
	}
	b.self = p.Name.KeyInt()

	done := make(chan result, 4)
	ctx := context.Background()
	// A FROST party per wire revision: a drone facing a client that did not
	// say which one it speaks runs both, and the one the client answers
	// completes.
	wires := []int{p.Wire}
	if p.Wire == 0 {
		wires = []int{1, 2}
	}
	switch p.Op + "/" + p.Protocol {
	case "/frost", "reshare/frost":
		key := loadFrost(p.Share, fail)
		params := tss.NewReSharingParameters(tss.Edwards(), tss.NewPeerContext(p.OldPeers), tss.NewPeerContext(p.NewPeers), p.Name, p.OldPartycount, p.OldThreshold, p.NewPartycount, p.NewThreshold)
		params.SetBroker(b)
		for _, w := range wires {
			start := frosttss.NewResharing
			if w >= 2 {
				start = frosttss.NewResharingV2
			}
			k := *key
			k.Xi = new(big.Int).Set(key.Xi)
			rs, err := start(ctx, params, &k)
			if err != nil {
				fail(fmt.Errorf("start frost resharing (wire %d): %w", w, err))
			}
			go func() {
				select {
				case <-rs.Done:
					done <- result{}
				case err := <-rs.Err:
					done <- result{err: err}
				}
			}()
		}
	case "/dkls23", "reshare/dkls23":
		key := loadDkls(p.Share, fail)
		// As a drone does: the peer context is the union of both committees.
		union := tss.SortPartyIDs(append(append(tss.UnSortedPartyIDs{}, p.OldPeers...), p.NewPeers...))
		params := tss.NewParameters(tss.S256(), tss.NewPeerContext(union), p.Name, len(union), p.NewThreshold)
		params.SetBroker(b)
		rs, err := dklstss.NewResharing(ctx, params, key.ECDSAPub, key, p.OldPeers, p.NewPeers, p.NewThreshold)
		if err != nil {
			fail(fmt.Errorf("start dkls23 resharing: %w", err))
		}
		go func() {
			select {
			case <-rs.Done:
				done <- result{}
			case err := <-rs.Err:
				done <- result{err: err}
			}
		}()
	case "keygen/frost":
		params := tss.NewParameters(tss.Edwards(), tss.NewPeerContext(p.Peers), p.Name, len(p.Peers), p.Threshold)
		params.SetBroker(b)
		for _, w := range wires {
			start := frosttss.NewKeygen
			if w >= 2 {
				start = frosttss.NewKeygenV2
			}
			kg, err := start(ctx, params)
			if err != nil {
				fail(fmt.Errorf("start frost keygen (wire %d): %w", w, err))
			}
			go func() {
				select {
				case k := <-kg.Done:
					done <- result{data: map[string]any{"pubkey": hex.EncodeToString(frost.EncodeElement(k.GroupPublicKey))}}
				case err := <-kg.Err:
					done <- result{err: err}
				}
			}()
		}
	case "keygen/dkls23":
		params := tss.NewParameters(tss.S256(), tss.NewPeerContext(p.Peers), p.Name, len(p.Peers), p.Threshold)
		params.SetBroker(b)
		kg, err := dklstss.NewKeygen(ctx, params)
		if err != nil {
			fail(fmt.Errorf("start dkls23 keygen: %w", err))
		}
		go func() {
			select {
			case k := <-kg.Done:
				done <- result{data: map[string]any{"pubkey": hex.EncodeToString(elliptic.MarshalCompressed(tss.S256(), k.ECDSAPub.X(), k.ECDSAPub.Y()))}}
			case err := <-kg.Err:
				done <- result{err: err}
			}
		}()
	case "sign/frost":
		key := loadFrost(p.Share, fail)
		digest := decodeHex(p.Digest, fail)
		params := tss.NewParameters(tss.Edwards(), tss.NewPeerContext(p.Peers), p.Name, len(p.Peers), p.Threshold)
		params.SetBroker(b)
		for _, w := range wires {
			start := key.NewSigning
			if w >= 2 {
				start = key.NewSigningV2
			}
			sg, err := start(ctx, digest, params)
			if err != nil {
				fail(fmt.Errorf("start frost signing (wire %d): %w", w, err))
			}
			go func() {
				select {
				case sig := <-sg.Done:
					done <- result{data: map[string]any{"signature": hex.EncodeToString(sig.Signature)}}
				case err := <-sg.Err:
					done <- result{err: err}
				}
			}()
		}
	case "sign/dkls23":
		key := loadDkls(p.Share, fail)
		digest := decodeHex(p.Digest, fail)
		params := tss.NewParameters(tss.S256(), tss.NewPeerContext(p.Peers), p.Name, len(p.Peers), p.Threshold)
		params.SetBroker(b)
		subset := tss.SortPartyIDs(tss.UnSortedPartyIDs(params.Parties().IDs()))
		sp, err := dklstss.NewSigning(ctx, params, key, digest, subset, nil)
		if err != nil {
			fail(fmt.Errorf("start dkls23 signing: %w", err))
		}
		go func() {
			select {
			case sig := <-sp.Done:
				out := make([]byte, 64)
				sig.R.FillBytes(out[:32])
				sig.S.FillBytes(out[32:])
				done <- result{data: map[string]any{"signature": hex.EncodeToString(out)}}
			case err := <-sp.Err:
				done <- result{err: err}
			}
		}()
	default:
		fail(fmt.Errorf("unsupported op/protocol %q/%q", p.Op, p.Protocol))
	}

	// Inbound messages, until the session ends one way or the other.
	go func() {
		for {
			line, err := in.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				var m tss.JsonMessage
				if jerr := json.Unmarshal(line, &m); jerr != nil {
					done <- result{err: fmt.Errorf("parse message: %w", jerr)}
					return
				}
				if m.From == nil {
					done <- result{err: fmt.Errorf("message without a sender")}
					return
				}
				if os.Getenv("TSS_PEER_DEBUG") != "" {
					fmt.Fprintf(os.Stderr, "peer <- %s from=%s\n", m.Type, m.From.Id)
				}
				if rerr := b.Receive(&m); rerr != nil {
					done <- result{err: fmt.Errorf("%s: %w", m.Type, rerr)}
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case r := <-done:
		if r.err != nil {
			fail(r.err)
		}
		b.say("tss-peer:done", r.data)
	case <-time.After(2 * time.Minute):
		fail(fmt.Errorf("timed out"))
	}
}

// result is how a session ended.
type result struct {
	data map[string]any
	err  error
}

func loadFrost(share string, fail func(error)) *frosttss.Key {
	var key *frosttss.Key
	if err := json.Unmarshal([]byte(share), &key); err != nil || key == nil {
		fail(fmt.Errorf("parse frost share: %v", err))
	}
	return key
}

func loadDkls(share string, fail func(error)) *dklstss.Key {
	key, err := dklstss.Load(strings.NewReader(share))
	if err != nil {
		fail(fmt.Errorf("parse dkls23 share: %w", err))
	}
	return key
}

func decodeHex(s string, fail func(error)) []byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		fail(fmt.Errorf("bad hex digest %q", s))
	}
	return b
}
