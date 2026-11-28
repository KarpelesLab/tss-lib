package frosttss

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/KarpelesLab/tss-lib/v2/common"
	"github.com/KarpelesLab/tss-lib/v2/crypto"
	"github.com/KarpelesLab/tss-lib/v2/crypto/frost"
	"github.com/KarpelesLab/tss-lib/v2/crypto/frostenc"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

// The v2 resharing wire ("frost:ed25519:reshare:v2:roundN"). It is the v1
// protocol with two additions, and is what tsslib-rs speaks from 0.2.17:
//
//   - The round-3 sub-shares travel sealed under the crypto/frostenc
//     envelope (X25519 + HKDF-SHA256 + ChaCha20-Poly1305) instead of relying
//     on the broker's channel for confidentiality. Each new member publishes
//     a fresh ephemeral X25519 key and a nonce in its round-2 ACK, and each
//     old dealer seals every sub-share to that key with its own per-run
//     ephemeral key.
//
//   - Every message is point-to-point, so nothing stops an old dealer from
//     showing each new member a different polynomial with the same constant
//     term: each sub-share then verifies and the group key checks out. To
//     catch that, each new member's round-4 ACK carries a digest of its view
//     (resharingAckDigest: group key, chain code, both committees, every
//     dealer's commitments). New members compare it with their own, and
//     old-only members report success only once all new members sent the
//     same digest; any mismatch aborts the session.
//
// The message types differ from v1's, so a v1 peer never mistakes a v2
// message for its own: it sees an unknown type.

const (
	resharingV2TypePrefix = "frost:ed25519:reshare:v2:"
	resharingV1TypePrefix = "frost:ed25519:reshare:"
)

// resharingRound3ADPrefix starts the associated data of a sealed round-3
// sub-share; resharingAckDigestTag domain-separates the round-4 view digest.
var (
	resharingRound3ADPrefix = []byte("frosttss/reshare/r3/v2|")
	resharingAckDigestTag   = []byte("frosttss/reshare/ack-digest/v2")
)

// resharingRound2msgV2 is a new member's round-2 ACK: the ephemeral X25519
// key and the nonce the old dealers seal its sub-shares to.
type resharingRound2msgV2 struct {
	EphPub       []byte `json:"eph_pub"`       // 32-byte X25519 public key
	SessionNonce []byte `json:"session_nonce"` // 16 bytes; fresh per reshare run
}

// resharingRound3msg1V2 is an old dealer's sub-share for one new member: the
// dealer's ephemeral X25519 key and the sub-share (a canonical 32-byte
// little-endian scalar) sealed to the recipient.
type resharingRound3msg1V2 struct {
	EphPub     []byte `json:"eph_pub"`
	Ciphertext []byte `json:"ciphertext"`
}

// resharingRound4msgV2 is a new member's round-4 ACK: resharingAckDigest of
// its view of the resharing.
type resharingRound4msgV2 struct {
	Digest []byte `json:"digest"`
}

// resharingV2State is what a v2 session keeps on top of the v1 state.
type resharingV2State struct {
	mu sync.Mutex

	// Old side: this dealer's ephemeral key, and each new member's key and
	// nonce (by PartyID key) from its round-2 ACK.
	ephPriv, ephPub []byte
	newEphPubs      map[string][]byte
	newNonces       map[string][]byte

	// New side: the key and nonce published in our round-2 ACK.
	myEphPriv, myEphPub []byte
	myNonce             []byte

	// Finish: our own view digest (new members), the other new members'
	// digests once all arrived, and our new key (new members).
	myDigest    []byte
	peerIDs     []*tss.PartyID
	peerDigests [][]byte
	peersIn     bool
	newKey      *Key
}

// NewResharingV2 is NewResharing on the v2 wire: round-3 sub-shares are
// sealed to each new member and the round-4 ACKs cross-check every new
// member's view of the dealers' commitments. Every party of a session must
// use the same version.
func NewResharingV2(ctx context.Context, params *tss.ReSharingParameters, input *Key) (*Resharing, error) {
	return newResharing(ctx, params, input, true)
}

// msgType returns the wire type of a round message for this session's
// protocol version.
func (rs *Resharing) msgType(round string) string {
	if rs.v2 != nil {
		return resharingV2TypePrefix + round
	}
	return resharingV1TypePrefix + round
}

// initV2 samples a new member's ephemeral key and nonce. They are sampled
// before any old-side round runs: a member of both committees seals a
// sub-share to itself in round 3, which may fire before its round 2.
func (rs *Resharing) initV2() error {
	st := &resharingV2State{
		newEphPubs: make(map[string][]byte),
		newNonces:  make(map[string][]byte),
	}
	rs.v2 = st
	if !rs.params.IsNewCommittee() {
		return nil
	}
	priv, pub, err := frostenc.NewEphemeralKey(rs.params.Rand())
	if err != nil {
		return fmt.Errorf("frostenc.NewEphemeralKey: %w", err)
	}
	nonce := make([]byte, resharingSessionNonceLen)
	if _, err := io.ReadFull(rs.params.Rand(), nonce); err != nil {
		return fmt.Errorf("rand for reshare round-2 nonce: %w", err)
	}
	st.myEphPriv, st.myEphPub, st.myNonce = priv, pub, nonce
	if rs.params.IsOldCommittee() {
		self := rs.params.PartyID().KeyInt().String()
		st.newEphPubs[self] = pub
		st.newNonces[self] = nonce
	}
	return nil
}

// newDealerKey samples this old dealer's per-run ephemeral X25519 key.
func (st *resharingV2State) newDealerKey(rng io.Reader) error {
	priv, pub, err := frostenc.NewEphemeralKey(rng)
	if err != nil {
		return fmt.Errorf("frostenc.NewEphemeralKey: %w", err)
	}
	st.mu.Lock()
	st.ephPriv, st.ephPub = priv, pub
	st.mu.Unlock()
	return nil
}

// round2Ack is this new member's round-2 ACK.
func (st *resharingV2State) round2Ack() *resharingRound2msgV2 {
	return &resharingRound2msgV2{EphPub: st.myEphPub, SessionNonce: st.myNonce}
}

// harvestNewKeys records each new member's round-2 key and nonce.
func (st *resharingV2State) harvestNewKeys(ids []*tss.PartyID, msgs []*resharingRound2msgV2) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	for n, pid := range ids {
		m := msgs[n]
		if m == nil || len(m.EphPub) != frostenc.EphemeralKeyBytes || len(m.SessionNonce) != resharingSessionNonceLen {
			return tss.NewError(
				fmt.Errorf("new party %s sent malformed round-2 keys", pid),
				"frost-reshare-round3", 0, nil, pid)
		}
		k := pid.KeyInt().String()
		st.newEphPubs[k] = m.EphPub
		st.newNonces[k] = m.SessionNonce
	}
	return nil
}

// resharingRound3AD is the associated data of a sealed round-3 sub-share:
//
//	"frosttss/reshare/r3/v2|" || recipientNonce || "|" || senderPub || "|" || recipientPub
func resharingRound3AD(recipientNonce, senderPub, recipientPub []byte) []byte {
	ad := make([]byte, 0, len(resharingRound3ADPrefix)+len(recipientNonce)+len(senderPub)+len(recipientPub)+2)
	ad = append(ad, resharingRound3ADPrefix...)
	ad = append(ad, recipientNonce...)
	ad = append(ad, '|')
	ad = append(ad, senderPub...)
	ad = append(ad, '|')
	ad = append(ad, recipientPub...)
	return ad
}

// sealShare seals a sub-share to the new member to.
func (st *resharingV2State) sealShare(rng io.Reader, to *tss.PartyID, share *big.Int) (*resharingRound3msg1V2, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	k := to.KeyInt().String()
	recipientPub, recipientNonce := st.newEphPubs[k], st.newNonces[k]
	if recipientPub == nil || recipientNonce == nil || st.ephPriv == nil {
		return nil, fmt.Errorf("missing new-party eph key for %s", to)
	}
	plaintext := frost.EncodeScalar(share)
	defer clear(plaintext)
	ad := resharingRound3AD(recipientNonce, st.ephPub, recipientPub)
	ct, err := frostenc.SealShare(rng, st.ephPriv, recipientPub, ad, plaintext)
	if err != nil {
		return nil, fmt.Errorf("seal reshare share to %s: %w", to, err)
	}
	return &resharingRound3msg1V2{EphPub: st.ephPub, Ciphertext: ct}, nil
}

// openShare opens a sub-share an old dealer sealed to us. The plaintext must
// be a canonical 32-byte little-endian scalar.
func (st *resharingV2State) openShare(m *resharingRound3msg1V2) (*big.Int, error) {
	if len(m.EphPub) != frostenc.EphemeralKeyBytes {
		return nil, fmt.Errorf("malformed eph pub")
	}
	st.mu.Lock()
	priv, pub, nonce := st.myEphPriv, st.myEphPub, st.myNonce
	st.mu.Unlock()
	ad := resharingRound3AD(nonce, m.EphPub, pub)
	pt, err := frostenc.OpenShare(priv, m.EphPub, ad, m.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("share failed to open: %w", err)
	}
	defer clear(pt)
	if len(pt) != 32 {
		return nil, fmt.Errorf("sent a malformed share scalar")
	}
	share, err := frost.DecodeScalar(pt)
	if err != nil {
		return nil, fmt.Errorf("sent a malformed share scalar: %w", err)
	}
	return share, nil
}

// resharingAckDigest is the digest of a new member's view of the resharing,
// exchanged in the round-4 ACK: common.SHA512_256 (length-framed) over
//
//	tag, groupPublicKey, chainCode,
//	LE64(oldThreshold), LE64(len(old)), each old party key,
//	LE64(newThreshold), LE64(len(new)), each new party key,
//	LE64(len(dealers)), then per old dealer in committee order:
//	LE64(len(commitments)) and each commitment's canonical encoding.
//
// It is identical for all new members exactly when every dealer showed each
// of them the same polynomial.
func resharingAckDigest(groupPub *crypto.ECPoint, chainCode []byte, oldIDs []*tss.PartyID, oldThreshold int, newIDs []*tss.PartyID, newThreshold int, dealerCommitments [][]*crypto.ECPoint) []byte {
	le64 := func(n int) []byte {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(n))
		return b
	}
	parts := [][]byte{resharingAckDigestTag, frost.EncodeElement(groupPub), chainCode, le64(oldThreshold), le64(len(oldIDs))}
	for _, p := range oldIDs {
		parts = append(parts, p.KeyInt().Bytes())
	}
	parts = append(parts, le64(newThreshold), le64(len(newIDs)))
	for _, p := range newIDs {
		parts = append(parts, p.KeyInt().Bytes())
	}
	parts = append(parts, le64(len(dealerCommitments)))
	for _, vj := range dealerCommitments {
		parts = append(parts, le64(len(vj)))
		for _, v := range vj {
			parts = append(parts, frost.EncodeElement(v))
		}
	}
	return common.SHA512_256(parts...)
}

// finishRound4V2 ends a new member's round 4: record the new key and the
// digest of our view, ACK every other party with the digest, and wait for
// the other new members' digests.
func (rs *Resharing) finishRound4V2(newKey *Key, dealerCommitments [][]*crypto.ECPoint) {
	Pi := rs.params.PartyID()
	oldIDs := rs.params.OldParties().IDs()
	newIDs := rs.params.NewParties().IDs()
	digest := resharingAckDigest(rs.groupPubKey, newKey.ChainCode, oldIDs, rs.params.Threshold(), newIDs, rs.params.NewThreshold(), dealerCommitments)

	st := rs.v2
	st.mu.Lock()
	st.newKey = newKey
	st.myDigest = digest
	st.mu.Unlock()

	// ACK all old+new parties except self, once each (a member of both
	// committees is listed in both).
	r4 := &resharingRound4msgV2{Digest: digest}
	seen := map[string]bool{Pi.KeyInt().String(): true}
	for _, Pj := range rs.params.OldAndNewParties() {
		k := Pj.KeyInt().String()
		if seen[k] {
			continue
		}
		seen[k] = true
		rs.params.Broker().Receive(tss.JsonWrap(rs.msgType("round4"), r4, Pi, Pj))
	}

	// Old (and dual) members registered their ACK receiver in round 3.
	if !rs.params.IsOldCommittee() {
		var otherNewIds []*tss.PartyID
		for _, Pj := range newIDs {
			if Pj.KeyInt().Cmp(Pi.KeyInt()) != 0 {
				otherNewIds = append(otherNewIds, Pj)
			}
		}
		rs.setupRound4ReceiverV2(otherNewIds)
		return
	}
	rs.tryFinishV2()
}

// setupRound4ReceiverV2 registers the round-4 ACK receiver: the other new
// members' digests.
func (rs *Resharing) setupRound4ReceiverV2(otherNewIds []*tss.PartyID) {
	st := rs.v2
	if len(otherNewIds) == 0 {
		st.mu.Lock()
		st.peersIn = true
		st.mu.Unlock()
		go rs.tryFinishV2()
		return
	}
	rcv := tss.NewJsonExpect[resharingRound4msgV2](rs.msgType("round4"), otherNewIds, func(ids []*tss.PartyID, msgs []*resharingRound4msgV2) {
		digests := make([][]byte, len(msgs))
		for n, m := range msgs {
			if m == nil || len(m.Digest) != 32 {
				pid := ids[n]
				sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
					fmt.Errorf("new party %s sent a malformed round-4 digest", pid),
					"frost-reshare-round5", 0, nil, pid)))
				return
			}
			digests[n] = m.Digest
		}
		st.mu.Lock()
		st.peerIDs, st.peerDigests, st.peersIn = ids, digests, true
		st.mu.Unlock()
		rs.tryFinishV2()
	})
	rs.params.Broker().Connect(rs.msgType("round4"), rcv)
}

// tryFinishV2 delivers the result once everything it depends on is in: the
// other new members' digests and, for a new member, its own key and digest.
// Every digest must agree — a dealer that showed different polynomials to
// different new members makes their views, and so their digests, differ.
// An old-only member succeeds only once every new member confirmed the same
// view, so it never retires its share for an unusable resharing.
func (rs *Resharing) tryFinishV2() {
	st := rs.v2
	st.mu.Lock()
	if !st.peersIn {
		st.mu.Unlock()
		return
	}
	var expected []byte
	if rs.params.IsNewCommittee() {
		if st.myDigest == nil {
			st.mu.Unlock()
			return // our own round 4 has not run yet
		}
		expected = st.myDigest
	} else {
		if len(st.peerDigests) == 0 {
			st.mu.Unlock()
			return
		}
		expected = st.peerDigests[0]
	}
	var culprit *tss.PartyID
	for n, d := range st.peerDigests {
		if !bytes.Equal(d, expected) {
			culprit = st.peerIDs[n]
			break
		}
	}
	newKey := st.newKey
	st.mu.Unlock()

	if culprit != nil {
		sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
			fmt.Errorf("new party %s reported a different resharing view (inconsistent dealer commitments)", culprit),
			"frost-reshare-round5", 0, nil, culprit)))
		return
	}
	// The new committee holds a consistent resharing: an old member's share
	// is retired here, as in the v1 round 5.
	if rs.params.IsOldCommittee() {
		if rs.input != nil {
			common.ZeroizeBigInt(rs.input.Xi)
		}
		common.ZeroizeBigInt(rs.wi)
		rs.wi = nil
	}
	if rs.ctx.Err() != nil {
		sendOnce(&rs.errOnce, rs.Err, rs.ctx.Err())
		return
	}
	sendOnce(&rs.doneOnce, rs.Done, newKey)
}
