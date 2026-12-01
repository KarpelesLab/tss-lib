package ole

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/KarpelesLab/tss-lib/v2/common"
	"github.com/KarpelesLab/tss-lib/v2/tss"
)

// Alice's choice vector is α's bits plus a fresh random pad, so that the KOS
// check value she publishes does not depend on α alone (see PadBits).
func TestAliceStep1PadsChoiceBits(t *testing.T) {
	q := tss.S256().Params().N
	extReceiver, extSender := setupParties(t)
	alpha := common.GetRandomPositiveInt(rand.Reader, q)
	beta := common.GetRandomPositiveInt(rand.Reader, q)
	sid := []byte("pad-test")

	msg1, st1, err := AliceStep1(sid, extReceiver, alpha)
	if err != nil {
		t.Fatal(err)
	}
	if msg1.L != ExtBits || ExtBits != 416 {
		t.Fatalf("extension length %d, want %d (=416)", msg1.L, ExtBits)
	}
	if len(st1.keys) != ScalarBits {
		t.Fatalf("Alice kept %d OT outputs, want %d (pad outputs dropped)", len(st1.keys), ScalarBits)
	}

	// Same α, same sid: without the pad the two envelopes would be the same
	// bytes, check value included. With it they are unrelated.
	msg2, _, err := AliceStep1(sid, extReceiver, alpha)
	if err != nil {
		t.Fatal(err)
	}
	if msg1.X == msg2.X && bytes.Equal(msg1.U[0], msg2.U[0]) {
		t.Fatal("two extensions of the same α produced the same envelope: no fresh pad")
	}

	// The multiplication still comes out right.
	bMsg, uB, err := BobStep1(sid, extSender, beta, msg1)
	if err != nil {
		t.Fatal(err)
	}
	if len(bMsg.Corrections) != ScalarBits {
		t.Fatalf("Bob sent %d corrections, want %d", len(bMsg.Corrections), ScalarBits)
	}
	uA, err := AliceStep2(st1, bMsg)
	if err != nil {
		t.Fatal(err)
	}
	got := new(big.Int).Add(uA, uB)
	got.Mod(got, q)
	want := new(big.Int).Mul(alpha, beta)
	want.Mod(want, q)
	if got.Cmp(want) != 0 {
		t.Fatal("u_A + u_B != α·β")
	}
}

// An envelope from a peer that predates the pad (L = 256) leaks its sender's
// secret; Bob refuses it rather than answer.
func TestBobRejectsUnpaddedExtension(t *testing.T) {
	q := tss.S256().Params().N
	extReceiver, extSender := setupParties(t)
	sid := []byte("unpadded")
	choice := make([]byte, ScalarBits/8)
	if _, err := rand.Read(choice); err != nil {
		t.Fatal(err)
	}
	msg, _, err := extReceiver.Extend(sid, choice, ScalarBits)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := BobStep1(sid, extSender, common.GetRandomPositiveInt(rand.Reader, q), msg); err == nil {
		t.Fatal("Bob accepted an unpadded (L=256) extension")
	}
}
