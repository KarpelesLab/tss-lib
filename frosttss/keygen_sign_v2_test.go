package frosttss

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/KarpelesLab/tss-lib/v2/crypto/frost"
	"github.com/KarpelesLab/tss-lib/v2/tss"
	"github.com/stretchr/testify/require"
)

// A v2 keygen followed by a v2 signing: the signature verifies as a plain
// Ed25519 signature under the generated key.
func TestKeygenAndSigningV2(t *testing.T) {
	const n, threshold = 3, 1
	pids := tss.GenerateTestPartyIDs(n)
	ctx := tss.NewPeerContext(pids)

	hub := newTestHub(n)
	kgs := make([]*Keygen, n)
	for i := range pids {
		params := tss.NewParameters(tss.Edwards(), ctx, pids[i], n, threshold)
		params.SetBroker(hub.brokers[i])
		kg, err := NewKeygenV2(context.Background(), params)
		require.NoError(t, err)
		require.Equal(t, "frost:ed25519:keygen:v2:round1", kg.msgType("round1"))
		kgs[i] = kg
	}
	keys := make([]*Key, n)
	for i, kg := range kgs {
		select {
		case keys[i] = <-kg.Done:
		case err := <-kg.Err:
			t.Fatalf("keygen error %d: %v", i, err)
		case <-time.After(time.Minute):
			t.Fatalf("keygen timeout %d", i)
		}
	}
	for _, k := range keys[1:] {
		require.True(t, keys[0].GroupPublicKey.Equals(k.GroupPublicKey))
	}

	msg := []byte("signed on the v2 wire")
	signHub := newTestHub(n)
	sgs := make([]*Signing, n)
	for i := range pids {
		params := tss.NewParameters(tss.Edwards(), ctx, pids[i], n, threshold)
		params.SetBroker(signHub.brokers[i])
		sg, err := keys[i].NewSigningV2(context.Background(), msg, params)
		require.NoError(t, err)
		require.Equal(t, "frost:ed25519:sign:v2:round2", sg.msgType("round2"))
		sgs[i] = sg
	}
	pub := ed25519.PublicKey(frost.EncodeElement(keys[0].GroupPublicKey))
	for i, sg := range sgs {
		select {
		case sig := <-sg.Done:
			require.True(t, ed25519.Verify(pub, msg, sig.Signature), "party %d signature", i)
		case err := <-sg.Err:
			t.Fatalf("signing error %d: %v", i, err)
		case <-time.After(time.Minute):
			t.Fatalf("signing timeout %d", i)
		}
	}
}

// The v2 binding factors hash the group key; the v1 ones do not.
func TestBindingFactorsWithGroupKeyDiffer(t *testing.T) {
	cs := frost.Ed25519Ciphersuite()
	pids := tss.GenerateTestPartyIDs(2)
	g := cs.Group()
	commitments := []frost.NonceCommitment{
		{Identifier: pids[0].KeyInt(), Hiding: g.Generator(), Binding: g.Generator()},
		{Identifier: pids[1].KeyInt(), Hiding: g.Generator(), Binding: g.Generator()},
	}
	msg := []byte("m")
	v1 := frost.ComputeBindingFactors(cs, msg, commitments)
	keyA := bytes32(0x11)
	a := frost.ComputeBindingFactorsWithGroupKey(cs, keyA, msg, commitments)
	b := frost.ComputeBindingFactorsWithGroupKey(cs, bytes32(0x22), msg, commitments)
	id := pids[0].KeyInt().String()
	require.NotZero(t, v1[id].Cmp(a[id]))
	require.NotZero(t, a[id].Cmp(b[id]))
	require.Zero(t, a[id].Cmp(frost.ComputeBindingFactorsWithGroupKey(cs, keyA, msg, commitments)[id]))
}

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}
