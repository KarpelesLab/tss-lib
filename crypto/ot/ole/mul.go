package ole

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"github.com/KarpelesLab/tss-lib/v2/crypto/ot/otext"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

// ScalarBits is the bit length of secp256k1's scalar field. The
// multiplication consumes exactly this many OT extension rows per session.
//
// We deliberately do NOT add statistical padding (extra rows for hiding
// α from a malicious Bob). The protocol below is correct without it; the
// padding rows belong to DKLs23 §5's "Mul-then-check" composition, which
// is task #17 and folds in additional rows on its own.
const ScalarBits = 256

// BobMsg is Bob's message to Alice after his side of the multiplication
// completes: ScalarBits correction values, each in [0, q).
type BobMsg struct {
	Corrections []*big.Int
}

// AliceState carries Alice's per-session intermediate state between
// AliceStep1 (when she sends the OT extension message) and AliceStep2
// (when she processes Bob's reply).
//
// The struct holds Alice's OT extension outputs; treat it as sensitive
// and discard after AliceStep2 completes.
type AliceState struct {
	sid   []byte
	alpha *big.Int
	keys  [][otext.KeyLen]byte
}

// PadBits is the number of uniformly random choice bits appended to α's bits
// on every extension.
//
// The KOS consistency check makes Alice (the OT-extension receiver) reveal
// x_h = <χ_h, c> for σ = 80 challenges χ_h derived from public data (sid, U).
// If c were exactly the 256 bits of α, every envelope would hand anyone who
// sees it — the peer, or an eavesdropper on the p2p channel — 80 independent
// GF(2) linear equations in α: a handful of sessions with the same α-holder
// recovers the weighted key share λ_i·x_i. Standard KOS pads the choice
// vector: with c = bits(α) || r, r fresh and uniform, x = χ_α·α ⊕ χ_r·r.
// When the 80 × PadBits sub-matrix χ_r has full row rank, χ_r·r is uniform
// on GF(2)^80 and x is statistically independent of α. For a uniform χ_r the
// rank-deficiency probability is below 2^(80 − PadBits), so
// PadBits = σ + 80 = 160 bounds it by about 2^-80 (and keeps L a multiple
// of 8).
const PadBits = otext.Sigma + 80

// ExtBits is the OT-extension length of one ΠMul (the L Bob requires): α's
// bits plus the random pad. Only the first ScalarBits outputs feed the
// multiplication; the pad outputs are wiped and dropped on both sides.
const ExtBits = ScalarBits + PadBits

// AliceStep1 runs Alice's first step. Alice's choice bits are the
// little-endian bit-decomposition of α reduced mod q, followed by PadBits
// fresh random bits (see PadBits for why). Returns the OT extension message
// to send to Bob and Alice's per-session state.
func AliceStep1(sid []byte, extReceiver *otext.ExtReceiver, alpha *big.Int) (*otext.ExtendMsg1, *AliceState, error) {
	if extReceiver == nil {
		return nil, nil, errors.New("ole: AliceStep1 nil ExtReceiver")
	}
	if alpha == nil {
		return nil, nil, errors.New("ole: AliceStep1 nil alpha")
	}
	q := tss.S256().Params().N
	a := new(big.Int).Mod(alpha, q)

	// Choice bits: α, then the random pad — fresh on every call, so repeated
	// runs with the same α (retries, the two Mul-then-check runs) never
	// share pad bits.
	choice := make([]byte, ExtBits/8)
	alphaBits := bitsLE(a)
	copy(choice, alphaBits)
	clear(alphaBits)
	defer clear(choice)
	if _, err := rand.Read(choice[ScalarBits/8:]); err != nil {
		return nil, nil, fmt.Errorf("ole: AliceStep1 pad: %w", err)
	}

	extMsg, keys, err := extReceiver.Extend(sid, choice, ExtBits)
	if err != nil {
		return nil, nil, fmt.Errorf("ole: AliceStep1 OT extension: %w", err)
	}
	if len(keys) != ExtBits {
		return nil, nil, fmt.Errorf("ole: AliceStep1 unexpected key count %d (want %d)", len(keys), ExtBits)
	}
	// Only α's rows feed the multiplication; wipe and drop the pad outputs.
	for i := ScalarBits; i < len(keys); i++ {
		keys[i] = [otext.KeyLen]byte{}
	}
	keys = keys[:ScalarBits]

	return extMsg, &AliceState{
		sid:   append([]byte(nil), sid...),
		alpha: a,
		keys:  keys,
	}, nil
}

// BobStep1 runs Bob's side of the multiplication given Alice's extension
// message. Returns Bob's message (corrections) and Bob's share u_B ∈ F_q.
//
// Bob's share is u_B := −Σ_i m_0[i] (mod q); Alice's share, after
// AliceStep2, will satisfy u_A + u_B ≡ α·β (mod q).
func BobStep1(sid []byte, extSender *otext.ExtSender, beta *big.Int, aliceMsg *otext.ExtendMsg1) (*BobMsg, *big.Int, error) {
	if extSender == nil {
		return nil, nil, errors.New("ole: BobStep1 nil ExtSender")
	}
	if beta == nil {
		return nil, nil, errors.New("ole: BobStep1 nil beta")
	}
	if aliceMsg == nil {
		return nil, nil, errors.New("ole: BobStep1 nil aliceMsg")
	}
	// Rows ScalarBits.. carry Alice's random pad: they exist only to hide α
	// in the KOS check and are ignored below. An unpadded (L = 256) envelope
	// comes from a peer that predates the pad and is refused.
	if aliceMsg.L != ExtBits {
		return nil, nil, fmt.Errorf("ole: BobStep1 expected L=%d, got %d", ExtBits, aliceMsg.L)
	}
	q := tss.S256().Params().N
	b := new(big.Int).Mod(beta, q)

	m0, m1, err := extSender.Extend(sid, aliceMsg)
	if err != nil {
		return nil, nil, fmt.Errorf("ole: BobStep1 OT extension: %w", err)
	}

	corrections := make([]*big.Int, ScalarBits)
	uB := new(big.Int)
	twoToI := big.NewInt(1)

	for i := 0; i < ScalarBits; i++ {
		m0i := new(big.Int).SetBytes(m0[i][:])
		m0i.Mod(m0i, q)
		m1i := new(big.Int).SetBytes(m1[i][:])
		m1i.Mod(m1i, q)

		// contrib = β · 2^i (mod q)
		contrib := new(big.Int).Mul(b, twoToI)
		contrib.Mod(contrib, q)

		// c_i = m_0[i] − m_1[i] + β · 2^i (mod q)
		ci := new(big.Int).Sub(m0i, m1i)
		ci.Add(ci, contrib)
		ci.Mod(ci, q)
		corrections[i] = ci

		// u_B accumulates −m_0[i]
		uB.Sub(uB, m0i)

		// Advance 2^i for next round (still over Z; we reduce in the mul).
		twoToI = new(big.Int).Lsh(twoToI, 1)
	}
	uB.Mod(uB, q)
	for i := range m0 {
		m0[i], m1[i] = [otext.KeyLen]byte{}, [otext.KeyLen]byte{}
	}

	return &BobMsg{Corrections: corrections}, uB, nil
}

// AliceStep2 combines Bob's corrections with Alice's OT outputs to compute
// Alice's share u_A ∈ F_q. The protocol is invalid if Bob's message is
// missing or malformed; the caller should treat the error as an abort.
//
// After this call the underlying state is logically consumed; callers
// should discard the AliceState.
//
// Constant-time on α: the per-bit "add correction or not" decision is
// implemented as a byte-level conditional copy rather than an
// if-branch, so the running time and access pattern do not depend on
// the bits of α. α is the local party's secret scalar (k_i, σ_i, or
// ρ_i depending on the layer), so a data-dependent branch here is a
// usable side channel for a local attacker.
//
// The big.Int operations underneath are NOT inherently constant time
// (math/big is documented as variable-time), but with a fixed
// q-modulus and uniformly-bounded operands the per-iteration cost is
// effectively flat. The branch removal closes the structurally-clear
// leak.
func AliceStep2(state *AliceState, bobMsg *BobMsg) (*big.Int, error) {
	if state == nil {
		return nil, errors.New("ole: AliceStep2 nil state")
	}
	if bobMsg == nil {
		return nil, errors.New("ole: AliceStep2 nil bobMsg")
	}
	if len(bobMsg.Corrections) != ScalarBits {
		return nil, fmt.Errorf("ole: AliceStep2 expected %d corrections, got %d", ScalarBits, len(bobMsg.Corrections))
	}
	q := tss.S256().Params().N

	// Length up-front: at least one nil correction MUST surface as an
	// error rather than a panic-on-add. We range over the slice once
	// rather than checking only on the α=1 path because the latter is
	// itself a side channel (presence of a nil triggers different
	// timing than absence). With a fixed slice length the early check
	// is α-independent.
	for i, c := range bobMsg.Corrections {
		if c == nil {
			return nil, fmt.Errorf("ole: AliceStep2 nil correction[%d]", i)
		}
	}

	// Precompute the q-byte width once; both candidates are normalised
	// to this width for the conditional copy.
	const qBytes = 32
	uA := new(big.Int)
	for i := 0; i < ScalarBits; i++ {
		base := new(big.Int).SetBytes(state.keys[i][:])
		base.Mod(base, q)
		corrected := new(big.Int).Add(base, bobMsg.Corrections[i])
		corrected.Mod(corrected, q)

		// CT-select between base (α_i == 0) and corrected (α_i == 1)
		// via a byte-level mask. Both buffers always come from a Mod-q
		// reduction so they fit in qBytes; left-pad to fixed width.
		var baseBuf, corrBuf [qBytes]byte
		base.FillBytes(baseBuf[:])
		corrected.FillBytes(corrBuf[:])

		mask := byte(-(state.alpha.Bit(i) & 1)) // 0x00 if bit==0, 0xFF if bit==1
		var pick [qBytes]byte
		for b := 0; b < qBytes; b++ {
			pick[b] = baseBuf[b] ^ (mask & (baseBuf[b] ^ corrBuf[b]))
		}
		ki := new(big.Int).SetBytes(pick[:])
		uA.Add(uA, ki)
	}
	uA.Mod(uA, q)
	return uA, nil
}

// bitsLE returns the little-endian bit packing of v (32 bytes, lowest bit
// first within each byte) suitable for use as OT extension choice bits.
// v is interpreted modulo 2^256; bits at position ≥ 256 are dropped.
//
// Constant-time on v: the per-bit "set or not" is implemented as an
// unconditional shift-OR rather than an if-branch. v is α — the local
// party's secret scalar (k_i, σ_i, or ρ_i depending on the call site).
// math/big.Int.Bit itself is not a documented CT primitive, but with
// v ranging over [0, q) on secp256k1 it has a fixed 4-word storage
// layout so per-bit access is timing-uniform in practice. Removing the
// surrounding if-branch closes the structurally-clear leak.
func bitsLE(v *big.Int) []byte {
	out := make([]byte, ScalarBits/8)
	for i := 0; i < ScalarBits; i++ {
		out[i/8] |= byte(v.Bit(i)) << (uint(i) & 7)
	}
	return out
}
