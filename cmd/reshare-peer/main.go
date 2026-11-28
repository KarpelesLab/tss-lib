// Command reshare-peer plays one old-committee party of a resharing over
// stdin/stdout, so another implementation of the protocols (tsslib-rs) can be
// tested against this one.
//
// The first line on stdin describes the session, in the shape a WalletSign
// drone receives it, plus the party's share:
//
//	{"old_peers": [...], "new_peers": [...], "name": {...},
//	 "old_partycount": 2, "new_partycount": 3,
//	 "old_threshold": 1, "new_threshold": 1,
//	 "protocol": "frost" | "dkls23", "wire": 1 | 2 (FROST; absent: both),
//	 "share": "<the party's key, as JSON>"}
//
// Every following line is a tss.JsonMessage for this party. Every line on
// stdout is a tss.JsonMessage this party sends, until a final
// {"type":"reshare-peer:done"} or {"type":"reshare-peer:error","data":"…"}.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"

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
	if !ok {
		return nil
	}
	return h.Receive(msg)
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
		b.say("reshare-peer:error", err.Error())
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

	done := make(chan error, 4)
	ctx := context.Background()
	switch p.Protocol {
	case "frost":
		var key *frosttss.Key
		if err := json.Unmarshal([]byte(p.Share), &key); err != nil {
			fail(fmt.Errorf("parse frost share: %w", err))
		}
		params := tss.NewReSharingParameters(tss.Edwards(), tss.NewPeerContext(p.OldPeers), tss.NewPeerContext(p.NewPeers), p.Name, p.OldPartycount, p.OldThreshold, p.NewPartycount, p.NewThreshold)
		params.SetBroker(b)
		// Wire 0 is a drone facing a client that did not say which revision
		// it speaks: both run side by side, and the one the client answers
		// completes.
		wires := []int{p.Wire}
		if p.Wire == 0 {
			wires = []int{1, 2}
		}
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
					done <- nil
				case err := <-rs.Err:
					done <- err
				}
			}()
		}
	case "dkls23":
		key, err := dklstss.Load(strings.NewReader(p.Share))
		if err != nil {
			fail(fmt.Errorf("parse dkls23 share: %w", err))
		}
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
				done <- nil
			case err := <-rs.Err:
				done <- err
			}
		}()
	default:
		fail(fmt.Errorf("unsupported protocol %q", p.Protocol))
	}

	// Inbound messages, until the session ends one way or the other.
	go func() {
		for {
			line, err := in.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				var m tss.JsonMessage
				if jerr := json.Unmarshal(line, &m); jerr != nil {
					done <- fmt.Errorf("parse message: %w", jerr)
					return
				}
				if m.From == nil {
					done <- fmt.Errorf("message without a sender")
					return
				}
				if rerr := b.Receive(&m); rerr != nil {
					done <- fmt.Errorf("%s: %w", m.Type, rerr)
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case err := <-done:
		if err != nil {
			fail(err)
		}
		b.say("reshare-peer:done", nil)
	case <-time.After(2 * time.Minute):
		fail(fmt.Errorf("timed out"))
	}
}
