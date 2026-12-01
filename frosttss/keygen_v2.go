package frosttss

import (
	"context"
	"encoding/binary"

	"github.com/KarpelesLab/tss-lib/v2/common"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

// The v2 keygen wire ("frost:ed25519:keygen:v2:roundN"), which is what
// tsslib-rs speaks from 0.2.17. It is the v1 protocol with one addition.
//
// Round 1 is a broadcast, but the broker only promises per-sender
// authenticity, not that every recipient saw the same message. A dealer that
// keeps its constant term (so its PoK and the group key still check out) but
// sends each peer a different higher-degree polynomial plus a matching share
// would leave every party with the same address and mutually inconsistent
// shares. To rule that out without an extra echo round, every party hashes
// the whole round-1 transcript it received (all parties' payloads, its own
// included, in committee order) and binds that digest into the associated
// data of every round-2 share envelope. Two honest parties whose round-1
// views differ cannot open each other's shares, so the session aborts.

const (
	keygenV1TypePrefix = "frost:ed25519:keygen:"
	keygenV2TypePrefix = "frost:ed25519:keygen:v2:"
)

var (
	keygenRound2ADPrefixV2 = []byte("frosttss/keygen/r2/v2|")
	keygenTranscriptTag    = []byte("frosttss/keygen/r1-transcript/v2")
)

// NewKeygenV2 is NewKeygen on the v2 wire: the round-2 share envelopes bind
// a digest of the round-1 broadcast as each party received it. Every party
// of a session must use the same version.
func NewKeygenV2(ctx context.Context, params *tss.Parameters) (*Keygen, error) {
	return newKeygen(ctx, params, true)
}

// msgType returns the wire type of a round message for this session's
// protocol version.
func (kg *Keygen) msgType(round string) string {
	if kg.v2 {
		return keygenV2TypePrefix + round
	}
	return keygenV1TypePrefix + round
}

// round2AD is the associated data of a sealed round-2 share. On the v2 wire:
//
//	"frosttss/keygen/r2/v2|" || senderNonce || "|" || senderPub || "|" ||
//	recipientPub || "|" || transcript
func (kg *Keygen) round2AD(senderSessionNonce, senderPub, recipientPub []byte) []byte {
	if !kg.v2 {
		return keygenRound2AD(senderSessionNonce, senderPub, recipientPub)
	}
	ad := make([]byte, 0, len(keygenRound2ADPrefixV2)+len(senderSessionNonce)+len(senderPub)+len(recipientPub)+len(kg.transcript)+3)
	ad = append(ad, keygenRound2ADPrefixV2...)
	ad = append(ad, senderSessionNonce...)
	ad = append(ad, '|')
	ad = append(ad, senderPub...)
	ad = append(ad, '|')
	ad = append(ad, recipientPub...)
	ad = append(ad, '|')
	ad = append(ad, kg.transcript...)
	return ad
}

// round1Transcript digests the round-1 broadcast as this party saw it:
// its own message and every peer's, in committee order.
func (kg *Keygen) round1Transcript(otherIds []*tss.PartyID, r1msgs []*keygenRound1msg) []byte {
	byKey := make(map[string]*keygenRound1msg, len(otherIds)+1)
	for n, pid := range otherIds {
		byKey[pid.KeyInt().String()] = r1msgs[n]
	}
	byKey[kg.params.PartyID().KeyInt().String()] = kg.myR1
	ids := kg.params.Parties().IDs()
	msgs := make([]*keygenRound1msg, len(ids))
	for n, pid := range ids {
		msgs[n] = byKey[pid.KeyInt().String()]
	}
	return keygenTranscript(kg.params.Threshold(), ids, msgs)
}

// keygenTranscript is the digest of a whole round-1 broadcast:
// common.SHA512_256 (length-framed) over
//
//	tag, LE64(threshold), LE64(len(parties)), then per party in committee
//	order: its key, LE64(len(commitments)), each commitment, the session
//	nonce, the ephemeral key, and the PoK's alpha.x, alpha.y and t.
func keygenTranscript(threshold int, ids []*tss.PartyID, msgs []*keygenRound1msg) []byte {
	le64 := func(n int) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(n))
		return b
	}
	parts := [][]byte{keygenTranscriptTag, le64(threshold), le64(len(ids))}
	for n, pid := range ids {
		m := msgs[n]
		parts = append(parts, pid.KeyInt().Bytes(), le64(len(m.PolyCommitments)))
		parts = append(parts, m.PolyCommitments...)
		parts = append(parts, m.SessionNonce, m.EphPub, m.SchnorrProofAlphaX, m.SchnorrProofAlphaY, m.SchnorrProofT)
	}
	return common.SHA512_256(parts...)
}
