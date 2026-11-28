package frosttss

import (
	"context"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"

	"github.com/KarpelesLab/tss-lib/v2/common"
	"github.com/KarpelesLab/tss-lib/v2/crypto"
	cmts "github.com/KarpelesLab/tss-lib/v2/crypto/commitments"
	"github.com/KarpelesLab/tss-lib/v2/crypto/frost"
	"github.com/KarpelesLab/tss-lib/v2/crypto/schnorr"
	"github.com/KarpelesLab/tss-lib/v2/crypto/vss"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

// Resharing reshares an existing FROST(Ed25519) key from an old committee to
// a (possibly disjoint, possibly different-sized) new committee, preserving
// the GroupPublicKey. The protocol shape mirrors eddsatss/resharing.go: old
// committee members run Lagrange interpolation on their share, VSS-share the
// resulting wi to the new committee, and the new committee aggregates.
//
// Resharing is not specified in RFC 9591 — it's a natural extension of the
// FROST DKG primitives and follows the same threshold cryptography pattern as
// the existing eddsatss resharing.
type Resharing struct {
	ctx    context.Context
	params *tss.ReSharingParameters
	input  *Key // old committee's key data (nil for pure new members)

	// Round 1 temp (old committee)
	wi        *big.Int // Lagrange-weighted local share, retained for the round-1 Schnorr PoK
	newVs     vss.Vs
	newShares vss.Shares
	vD        cmts.HashDeCommitment

	// Round 4 temp (new committee)
	groupPubKey  *crypto.ECPoint
	round5NewKey *Key

	// v2 wire (NewResharingV2): sealed round-3 sub-shares and a view digest
	// in the round-4 ACK. See resharing_v2.go.
	v2 *resharingV2State

	Done chan *Key
	Err  chan error

	// Once-guards on Done/Err so multi-writer error paths cannot block on
	// the size-1 buffer. See once_send.go for the rationale.
	doneOnce sync.Once
	errOnce  sync.Once
}

// buildResharingPoKSession returns the Session byte string for the
// round-1 Schnorr PoK on wi. Layout mirrors buildKeygenSession: FROST
// context || tag || length-prefix(partyKey) || sessionNonce. Distinct
// "reshare-wi-pok" tag domain-separates from the keygen DKG PoK.
func buildResharingPoKSession(partyKey *big.Int, sessionNonce []byte) []byte {
	pkBytes := partyKey.Bytes()
	out := make([]byte, 0, len(frost.ContextString)+len("reshare-wi-pok")+1+len(pkBytes)+len(sessionNonce))
	out = append(out, frost.ContextString...)
	out = append(out, []byte("reshare-wi-pok")...)
	out = append(out, byte(len(pkBytes)))
	out = append(out, pkBytes...)
	out = append(out, sessionNonce...)
	return out
}

// NewResharing starts a FROST(Ed25519) resharing protocol. For old committee
// members, input must be their existing key data. For pure new members, input
// must be nil.
//
// This speaks the v1 wire ("frost:ed25519:reshare:roundN"): sub-shares travel
// in the clear inside the broker's channel and the ACKs are empty. Peers must
// all use the same version; NewResharingV2 is the hardened one.
func NewResharing(ctx context.Context, params *tss.ReSharingParameters, input *Key) (*Resharing, error) {
	return newResharing(ctx, params, input, false)
}

func newResharing(ctx context.Context, params *tss.ReSharingParameters, input *Key, v2 bool) (*Resharing, error) {
	if !tss.SameCurve(params.EC(), frost.EdwardsCurve()) {
		return nil, fmt.Errorf("frosttss: FROST(Ed25519) requires the Ed25519 curve")
	}
	rs := &Resharing{
		ctx:    ctx,
		params: params,
		input:  input,
		Done:   make(chan *Key, 1),
		Err:    make(chan error, 1),
	}
	if v2 {
		if err := rs.initV2(); err != nil {
			return nil, err
		}
	}
	if params.IsOldCommittee() {
		if err := rs.round1Old(); err != nil {
			return nil, err
		}
	}
	if params.IsNewCommittee() {
		rs.setupNewRound1Receiver()
	}
	return rs, nil
}

// round1Old: old committee Lagrange-interpolates its share, builds VSS shares
// for the new committee, broadcasts a commitment over the new-VSS polynomial.
func (rs *Resharing) round1Old() error {
	Pi := rs.params.PartyID()
	i := Pi.Index
	ec := rs.params.EC()

	subset, err := rs.input.SubsetForParties(rs.params.OldParties().IDs())
	if err != nil {
		return fmt.Errorf("SubsetForParties: %w", err)
	}
	rs.input = subset

	xi := rs.input.Xi
	ks := rs.input.Ks
	if rs.params.Threshold()+1 > len(ks) {
		return fmt.Errorf("t+1=%d not satisfied by key count %d", rs.params.Threshold()+1, len(ks))
	}
	wi := PrepareForSigning(ec, i, len(rs.params.OldParties().IDs()), xi, ks)

	newKs := rs.params.NewParties().IDs().Keys()
	vi, shares, err := vss.Create(ec, rs.params.NewThreshold(), wi, newKs, rs.params.Rand())
	if err != nil {
		return fmt.Errorf("vss.Create: %w", err)
	}
	rs.wi = wi // retained for Zeroize on the ctx-cancel / success paths

	flatVis, err := crypto.FlattenECPoints(vi)
	if err != nil {
		return fmt.Errorf("FlattenECPoints: %w", err)
	}
	vCmt := cmts.NewHashCommitment(rs.params.Rand(), flatVis...)

	rs.newVs = vi
	rs.newShares = shares
	rs.vD = vCmt.D
	if rs.v2 != nil {
		if err := rs.v2.newDealerKey(rs.params.Rand()); err != nil {
			return err
		}
	}

	// Schnorr PoK on wi, bound to vi[0] = wi*G. Plus a fresh per-reshare
	// session nonce to defang PoK replay across reshare runs.
	sessionNonce := make([]byte, resharingSessionNonceLen)
	if _, err := rs.params.Rand().Read(sessionNonce); err != nil {
		return fmt.Errorf("rand for reshare session nonce: %w", err)
	}
	pokSession := buildResharingPoKSession(Pi.KeyInt(), sessionNonce)
	pok, err := schnorr.NewZKProof(pokSession, wi, vi[0], rs.params.Rand())
	if err != nil {
		return fmt.Errorf("schnorr.NewZKProof on wi: %w", err)
	}

	r1 := &resharingRound1msg{
		GroupPublicKey:     frost.EncodeElement(rs.input.GroupPublicKey),
		Vi0:                frost.EncodeElement(vi[0]),
		SessionNonce:       sessionNonce,
		SchnorrProofAlphaX: pok.Alpha.X().Bytes(),
		SchnorrProofAlphaY: pok.Alpha.Y().Bytes(),
		SchnorrProofT:      pok.T.Bytes(),
		VCommitment:        vCmt.C.Bytes(),
	}

	newParties := rs.params.NewParties().IDs()
	for _, Pj := range newParties {
		if Pj.KeyInt().Cmp(Pi.KeyInt()) == 0 {
			continue
		}
		m := tss.JsonWrap(rs.msgType("round1"), r1, Pi, Pj)
		rs.params.Broker().Receive(m)
	}
	if rs.params.IsNewCommittee() {
		selfMsg := tss.JsonWrap(rs.msgType("round1"), r1, Pi, Pi)
		rs.params.Broker().Receive(selfMsg)
	}

	var newOtherIds []*tss.PartyID
	for _, Pj := range newParties {
		if Pj.KeyInt().Cmp(Pi.KeyInt()) == 0 {
			continue
		}
		newOtherIds = append(newOtherIds, Pj)
	}
	if len(newOtherIds) == 0 {
		go rs.round3Old()
	} else if rs.v2 != nil {
		rcv := tss.NewJsonExpect[resharingRound2msgV2](rs.msgType("round2"), newOtherIds, func(ids []*tss.PartyID, msgs []*resharingRound2msgV2) {
			if err := rs.v2.harvestNewKeys(ids, msgs); err != nil {
				sendOnce(&rs.errOnce, rs.Err, err)
				return
			}
			rs.round3Old()
		})
		rs.params.Broker().Connect(rs.msgType("round2"), rcv)
	} else {
		rcv := tss.NewJsonExpect[resharingRound2msg](rs.msgType("round2"), newOtherIds, func(_ []*tss.PartyID, _ []*resharingRound2msg) {
			rs.round3Old()
		})
		rs.params.Broker().Connect(rs.msgType("round2"), rcv)
	}
	return nil
}

func (rs *Resharing) setupNewRound1Receiver() {
	allOldIds := make([]*tss.PartyID, len(rs.params.OldParties().IDs()))
	copy(allOldIds, rs.params.OldParties().IDs())
	rcv := tss.NewJsonExpect[resharingRound1msg](rs.msgType("round1"), allOldIds, func(ids []*tss.PartyID, msgs []*resharingRound1msg) {
		rs.round2New(ids, msgs)
	})
	rs.params.Broker().Connect(rs.msgType("round1"), rcv)
}

func (rs *Resharing) round2New(oldIds []*tss.PartyID, r1msgs []*resharingRound1msg) {
	if rs.ctx.Err() != nil {
		sendOnce(&rs.errOnce, rs.Err, rs.ctx.Err())
		return
	}
	Pi := rs.params.PartyID()
	ec := rs.params.EC()
	N := ec.Params().N

	// Verify all old parties agree on the GroupPublicKey AND each dealer's
	// Vi0 / Schnorr PoK on wi.
	var pub *crypto.ECPoint
	for n, msg := range r1msgs {
		pid := oldIds[n]
		candidate, err := frost.DecodeElement(msg.GroupPublicKey)
		if err != nil {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent invalid GroupPublicKey: %w", pid, err),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
		if pub == nil {
			pub = candidate
		} else if !pub.Equals(candidate) {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent inconsistent GroupPublicKey", pid),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}

		// Length caps + nonce length.
		if len(msg.SessionNonce) != resharingSessionNonceLen {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent session nonce of length %d (want %d)",
					pid, len(msg.SessionNonce), resharingSessionNonceLen),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
		if len(msg.Vi0) != keygenCommitmentBytes {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent Vi0 of length %d (want %d)",
					pid, len(msg.Vi0), keygenCommitmentBytes),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
		if len(msg.SchnorrProofAlphaX) > keygenCommitmentBytes ||
			len(msg.SchnorrProofAlphaY) > keygenCommitmentBytes ||
			len(msg.SchnorrProofT) > keygenScalarBytes {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent oversize Schnorr proof field", pid),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}

		// Decode and identity-reject vi[0].
		vi0, err := frost.DecodeElement(msg.Vi0)
		if err != nil {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent invalid Vi0: %w", pid, err),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
		vi0 = vi0.EightInvEight()
		if vi0.IsIdentity() {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s round-1 Vi0 is the curve identity", pid),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}

		// Verify Schnorr PoK on wi binding to vi0.
		alphaX := new(big.Int).SetBytes(msg.SchnorrProofAlphaX)
		alphaY := new(big.Int).SetBytes(msg.SchnorrProofAlphaY)
		alpha, err := crypto.NewECPoint(ec, alphaX, alphaY)
		if err != nil {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s sent invalid Schnorr alpha: %w", pid, err),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
		tScalar := new(big.Int).SetBytes(msg.SchnorrProofT)
		if tScalar.Cmp(N) >= 0 {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s Schnorr T not canonical (>= L)", pid),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
		pokSession := buildResharingPoKSession(pid.KeyInt(), msg.SessionNonce)
		pok := &schnorr.ZKProof{Alpha: alpha, T: tScalar}
		if !pok.Verify(pokSession, vi0) {
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s wi PoK verification failed", pid),
				"frost-reshare-round2", 0, nil, pid)))
			return
		}
	}
	rs.groupPubKey = pub

	// ACK to all old parties (excluding self if dual-membership).
	var r2 any = &resharingRound2msg{}
	if rs.v2 != nil {
		// v2: the ACK carries the key and nonce the dealers seal our
		// sub-share to.
		r2 = rs.v2.round2Ack()
	}
	for _, Pj := range rs.params.OldParties().IDs() {
		if Pj.KeyInt().Cmp(Pi.KeyInt()) == 0 {
			continue
		}
		m := tss.JsonWrap(rs.msgType("round2"), r2, Pi, Pj)
		rs.params.Broker().Receive(m)
	}

	rs.setupNewRound3Receiver(oldIds, r1msgs)
}

func (rs *Resharing) setupNewRound3Receiver(oldIds []*tss.PartyID, r1msgs []*resharingRound1msg) {
	var counter int32
	var r3msg1s []*resharingRound3msg1
	var r3msg1sV2 []*resharingRound3msg1V2
	var r3msg1Ids []*tss.PartyID
	var r3msg2s []*resharingRound3msg2
	var r3msg2Ids []*tss.PartyID

	check := func() {
		if atomic.AddInt32(&counter, 1) == 2 {
			rs.round4New(oldIds, r1msgs, r3msg1Ids, r3msg1s, r3msg1sV2, r3msg2Ids, r3msg2s)
		}
	}

	allOldIds := make([]*tss.PartyID, len(rs.params.OldParties().IDs()))
	copy(allOldIds, rs.params.OldParties().IDs())

	if rs.v2 != nil {
		rcv1 := tss.NewJsonExpect[resharingRound3msg1V2](rs.msgType("round3-1"), allOldIds, func(ids []*tss.PartyID, msgs []*resharingRound3msg1V2) {
			r3msg1sV2 = msgs
			r3msg1Ids = ids
			check()
		})
		rs.params.Broker().Connect(rs.msgType("round3-1"), rcv1)
	} else {
		rcv1 := tss.NewJsonExpect[resharingRound3msg1](rs.msgType("round3-1"), allOldIds, func(ids []*tss.PartyID, msgs []*resharingRound3msg1) {
			r3msg1s = msgs
			r3msg1Ids = ids
			check()
		})
		rs.params.Broker().Connect(rs.msgType("round3-1"), rcv1)
	}

	allOldIds2 := make([]*tss.PartyID, len(rs.params.OldParties().IDs()))
	copy(allOldIds2, rs.params.OldParties().IDs())

	rcv2 := tss.NewJsonExpect[resharingRound3msg2](rs.msgType("round3-2"), allOldIds2, func(ids []*tss.PartyID, msgs []*resharingRound3msg2) {
		r3msg2s = msgs
		r3msg2Ids = ids
		check()
	})
	rs.params.Broker().Connect(rs.msgType("round3-2"), rcv2)
}

func (rs *Resharing) round3Old() {
	if rs.ctx.Err() != nil {
		sendOnce(&rs.errOnce, rs.Err, rs.ctx.Err())
		return
	}
	Pi := rs.params.PartyID()

	newParties := rs.params.NewParties().IDs()
	for j, Pj := range newParties {
		share := rs.newShares[j]
		var r3m1 any = &resharingRound3msg1{Share: share.Share.Bytes()}
		if rs.v2 != nil {
			sealed, err := rs.v2.sealShare(rs.params.Rand(), Pj, share.Share)
			if err != nil {
				sendOnce(&rs.errOnce, rs.Err, err)
				return
			}
			r3m1 = sealed
		}
		m := tss.JsonWrap(rs.msgType("round3-1"), r3m1, Pi, Pj)
		rs.params.Broker().Receive(m)
	}

	vDBytes := common.BigIntsToBytes(rs.vD)
	r3m2 := &resharingRound3msg2{VDecommitment: vDBytes}
	for _, Pj := range newParties {
		m := tss.JsonWrap(rs.msgType("round3-2"), r3m2, Pi, Pj)
		rs.params.Broker().Receive(m)
	}

	rs.setupOldRound4Receiver()
}

func (rs *Resharing) setupOldRound4Receiver() {
	Pi := rs.params.PartyID()
	var otherNewIds []*tss.PartyID
	for _, Pj := range rs.params.NewParties().IDs() {
		if Pj.KeyInt().Cmp(Pi.KeyInt()) == 0 {
			continue
		}
		otherNewIds = append(otherNewIds, Pj)
	}
	if rs.v2 != nil {
		rs.setupRound4ReceiverV2(otherNewIds)
		return
	}
	if len(otherNewIds) == 0 {
		go rs.round5Old()
		return
	}
	rcv := tss.NewJsonExpect[resharingRound4msg](rs.msgType("round4"), otherNewIds, func(_ []*tss.PartyID, _ []*resharingRound4msg) {
		rs.round5Old()
	})
	rs.params.Broker().Connect(rs.msgType("round4"), rcv)
}

func (rs *Resharing) round4New(
	oldIds []*tss.PartyID,
	r1msgs []*resharingRound1msg,
	r3msg1Ids []*tss.PartyID,
	r3msg1s []*resharingRound3msg1,
	r3msg1sV2 []*resharingRound3msg1V2,
	r3msg2Ids []*tss.PartyID,
	r3msg2s []*resharingRound3msg2,
) {
	if rs.ctx.Err() != nil {
		sendOnce(&rs.errOnce, rs.Err, rs.ctx.Err())
		return
	}
	Pi := rs.params.PartyID()
	ec := rs.params.EC()
	allOldIds := rs.params.OldParties().IDs()

	oldKeyToIdx := make(map[string]int)
	for idx, p := range allOldIds {
		oldKeyToIdx[p.KeyInt().String()] = idx
	}
	r1ByOldIdx := make(map[int]*resharingRound1msg)
	for n, pid := range oldIds {
		if idx, ok := oldKeyToIdx[pid.KeyInt().String()]; ok {
			r1ByOldIdx[idx] = r1msgs[n]
		}
	}
	// The sub-share each old dealer sent us: in the clear on the v1 wire,
	// sealed (opened below) on v2.
	r3m1ByOldIdx := make(map[int]*resharingRound3msg1)
	r3m1V2ByOldIdx := make(map[int]*resharingRound3msg1V2)
	for n, pid := range r3msg1Ids {
		idx, ok := oldKeyToIdx[pid.KeyInt().String()]
		if !ok {
			continue
		}
		if rs.v2 != nil {
			r3m1V2ByOldIdx[idx] = r3msg1sV2[n]
		} else {
			r3m1ByOldIdx[idx] = r3msg1s[n]
		}
	}
	r3m2ByOldIdx := make(map[int]*resharingRound3msg2)
	for n, pid := range r3msg2Ids {
		if idx, ok := oldKeyToIdx[pid.KeyInt().String()]; ok {
			r3m2ByOldIdx[idx] = r3msg2s[n]
		}
	}

	newXi := big.NewInt(0)
	modQ := common.ModInt(ec.Params().N)
	vjc := make([][]*crypto.ECPoint, len(allOldIds))

	for j := 0; j < len(allOldIds); j++ {
		r1msg, ok := r1ByOldIdx[j]
		if !ok {
			sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("missing round1 message from old party %d", j))
			return
		}
		var shareInt *big.Int
		if rs.v2 != nil {
			sealed, ok := r3m1V2ByOldIdx[j]
			if !ok || sealed == nil {
				sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("missing round3-1 message from old party %d", j))
				return
			}
			opened, err := rs.v2.openShare(sealed)
			if err != nil {
				pid := allOldIds[j]
				sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
					fmt.Errorf("party %s: %w", pid, err),
					"frost-reshare-round4", 0, nil, pid)))
				return
			}
			shareInt = opened
		} else {
			r3msg1, ok := r3m1ByOldIdx[j]
			if !ok {
				sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("missing round3-1 message from old party %d", j))
				return
			}
			shareInt = new(big.Int).SetBytes(r3msg1.Share)
		}
		r3msg2, ok := r3m2ByOldIdx[j]
		if !ok {
			sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("missing round3-2 message from old party %d", j))
			return
		}

		vCj := new(big.Int).SetBytes(r1msg.VCommitment)
		vDj := cmts.NewHashDeCommitmentFromBytes(r3msg2.VDecommitment)
		cmtDeCmt := cmts.HashCommitDecommit{C: vCj, D: vDj}
		ok2, flatVs := cmtDeCmt.DeCommit()
		if !ok2 || len(flatVs) != (rs.params.NewThreshold()+1)*2 {
			sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("decommitment verify failed for old party %d", j))
			return
		}
		vj, err := crypto.UnFlattenECPoints(ec, flatVs)
		if err != nil {
			sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("UnFlattenECPoints old party %d: %w", j, err))
			return
		}
		for idx, v := range vj {
			vj[idx] = v.EightInvEight()
		}

		// Per-dealer cross-check: the round-1 Vi0 (already PoK-verified
		// in round2New) must match the vi[0] reconstructed from the
		// round-3 decommitment. A mismatch is dealer equivocation
		// between round 1 and round 3 — a coalition that signed the PoK
		// on one wi but then opened a different vi[0] to skew the share
		// derivation.
		round1Vi0, err := frost.DecodeElement(r1msg.Vi0)
		if err == nil {
			round1Vi0 = round1Vi0.EightInvEight()
		}
		if err != nil || !round1Vi0.Equals(vj[0]) {
			pid := allOldIds[j]
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("party %s round-1 Vi0 disagrees with round-3 vi[0] (equivocation)", pid),
				"frost-reshare-round4", 0, nil, pid)))
			return
		}
		vjc[j] = vj

		sharej := &vss.Share{
			Threshold: rs.params.NewThreshold(),
			ID:        Pi.KeyInt(),
			Share:     shareInt,
		}
		if !sharej.Verify(ec, rs.params.NewThreshold(), vj) {
			pid := allOldIds[j]
			sendOnce(&rs.errOnce, rs.Err, error(tss.NewError(
				fmt.Errorf("VSS share verification failed for old party %s", pid),
				"frost-reshare-round4", 0, nil, pid)))
			return
		}
		newXi = new(big.Int).Add(newXi, sharej.Share)
	}

	// Aggregate Vc and verify Vc[0] == groupPubKey.
	var err error
	Vc := make([]*crypto.ECPoint, rs.params.NewThreshold()+1)
	for c := 0; c <= rs.params.NewThreshold(); c++ {
		Vc[c] = vjc[0][c]
		for j := 1; j < len(vjc); j++ {
			Vc[c], err = Vc[c].Add(vjc[j][c])
			if err != nil {
				sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("Vc[%d].Add: %w", c, err))
				return
			}
		}
	}
	if !Vc[0].Equals(rs.groupPubKey) {
		sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("assertion failed: V_0 != GroupPublicKey"))
		return
	}

	newKs := make([]*big.Int, 0, rs.params.NewPartyCount())
	newBigXjs := make([]*crypto.ECPoint, rs.params.NewPartyCount())
	for j := 0; j < rs.params.NewPartyCount(); j++ {
		Pj := rs.params.NewParties().IDs()[j]
		kj := Pj.KeyInt()
		newKs = append(newKs, kj)
		newBigXj := Vc[0]
		z := big.NewInt(1)
		for c := 1; c <= rs.params.NewThreshold(); c++ {
			z = modQ.Mul(z, kj)
			newBigXj, err = newBigXj.Add(Vc[c].ScalarMult(z))
			if err != nil {
				sendOnce(&rs.errOnce, rs.Err, fmt.Errorf("computing newBigXj: %w", err))
				return
			}
		}
		newBigXjs[j] = newBigXj
	}

	newXi = new(big.Int).Mod(newXi, ec.Params().N)
	newKey := NewKey(rs.params.NewPartyCount())
	newKey.Xi = newXi
	newKey.ShareID = Pi.KeyInt()
	newKey.Ks = newKs
	newKey.BigXj = newBigXjs
	newKey.GroupPublicKey = rs.groupPubKey
	// ChainCode is a deterministic function of the joint public key,
	// which resharing preserves by construction. Derive it locally
	// rather than passing it through the protocol (saves a field on
	// the wire and prevents a malicious old-committee party from
	// influencing the new committee's chain code).
	newKey.ChainCode = DeriveChainCode(rs.groupPubKey)

	if rs.v2 != nil {
		rs.finishRound4V2(newKey, vjc)
		return
	}
	rs.round5NewKey = newKey

	r4 := &resharingRound4msg{}
	for _, Pj := range rs.params.OldAndNewParties() {
		if Pj.KeyInt().Cmp(Pi.KeyInt()) == 0 {
			continue
		}
		m := tss.JsonWrap(rs.msgType("round4"), r4, Pi, Pj)
		rs.params.Broker().Receive(m)
	}

	if rs.params.IsOldCommittee() {
		return // round5Old handles delivery on the dual path
	}

	var otherNewIds []*tss.PartyID
	for _, Pj := range rs.params.NewParties().IDs() {
		if Pj.KeyInt().Cmp(Pi.KeyInt()) == 0 {
			continue
		}
		otherNewIds = append(otherNewIds, Pj)
	}
	if len(otherNewIds) == 0 {
		sendOnce(&rs.doneOnce, rs.Done, newKey)
		return
	}
	rcv := tss.NewJsonExpect[resharingRound4msg](rs.msgType("round4"), otherNewIds, func(_ []*tss.PartyID, _ []*resharingRound4msg) {
		sendOnce(&rs.doneOnce, rs.Done, newKey)
	})
	rs.params.Broker().Connect(rs.msgType("round4"), rcv)
}

func (rs *Resharing) round5Old() {
	// Zeroize BEFORE the ctx-err early return. An attacker racing a ctx
	// cancel after round 3 (when shares are already on the wire) would
	// otherwise leave the old Xi resident on the heap while the new
	// committee already possesses the resharing data — defeating the
	// proactive-security claim. Always scrub on entry.
	if rs.input != nil {
		common.ZeroizeBigInt(rs.input.Xi)
	}
	common.ZeroizeBigInt(rs.wi)
	rs.wi = nil

	if rs.ctx.Err() != nil {
		sendOnce(&rs.errOnce, rs.Err, rs.ctx.Err())
		return
	}
	if rs.params.IsNewCommittee() && rs.round5NewKey != nil {
		sendOnce(&rs.doneOnce, rs.Done, rs.round5NewKey)
	} else {
		sendOnce(&rs.doneOnce, rs.Done, nil)
	}
}
