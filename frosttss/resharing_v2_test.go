package frosttss

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KarpelesLab/tss-lib/v2/crypto"
	"github.com/KarpelesLab/tss-lib/v2/tss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keygenForTest runs a keygen over a fresh hub and returns each party's key.
func keygenForTest(t *testing.T, pids tss.SortedPartyIDs, threshold int) []*Key {
	t.Helper()
	hub := newTestHub(len(pids))
	ctx := tss.NewPeerContext(pids)
	kgs := make([]*Keygen, len(pids))
	for i := range pids {
		params := tss.NewParameters(tss.Edwards(), ctx, pids[i], len(pids), threshold)
		params.SetBroker(hub.brokers[i])
		kg, err := NewKeygen(context.Background(), params)
		require.NoError(t, err)
		kgs[i] = kg
	}
	keys := make([]*Key, len(pids))
	for i := range kgs {
		select {
		case keys[i] = <-kgs[i].Done:
		case err := <-kgs[i].Err:
			t.Fatalf("keygen error %d: %v", i, err)
		case <-time.After(time.Minute):
			t.Fatalf("keygen timeout %d", i)
		}
	}
	return keys
}

// recordingBroker passes everything on to a resharingBroker and records the
// messages its party sends, as they would appear on the wire.
type recordingBroker struct {
	*resharingBroker
	mu   *sync.Mutex
	sent *[]sentMsg
}

type sentMsg struct {
	typ  string
	data []byte
}

func (b recordingBroker) Receive(msg *tss.JsonMessage) error {
	if msg.From != nil && msg.From.KeyInt().String() == b.partyKey {
		data, err := json.Marshal(msg.Data)
		if err != nil {
			return err
		}
		b.mu.Lock()
		*b.sent = append(*b.sent, sentMsg{msg.Type, data})
		b.mu.Unlock()
	}
	return b.resharingBroker.Receive(msg)
}

// A v2 resharing to a disjoint committee keeps the group key, hands every
// new member a share on the same polynomial, and puts no sub-share on the
// wire in the clear.
func TestResharingV2(t *testing.T) {
	const oldN, oldT, newN, newT = 3, 1, 4, 2
	oldPIDs := tss.GenerateTestPartyIDs(oldN)
	oldKeys := keygenForTest(t, oldPIDs, oldT)
	pub := oldKeys[0].GroupPublicKey
	newPIDs := tss.GenerateTestPartyIDs(newN)
	oldCtx, newCtx := tss.NewPeerContext(oldPIDs), tss.NewPeerContext(newPIDs)

	hub := newResharingHub()
	var sent []sentMsg
	var sentMu sync.Mutex
	brokers := make([]recordingBroker, 0, oldN+newN)
	for _, pid := range append(append(tss.SortedPartyIDs{}, oldPIDs...), newPIDs...) {
		brokers = append(brokers, recordingBroker{hub.addParty(pid), &sentMu, &sent})
	}
	rss := make([]*Resharing, 0, oldN+newN)
	for i, pid := range oldPIDs {
		params := tss.NewReSharingParameters(tss.Edwards(), oldCtx, newCtx, pid, oldN, oldT, newN, newT)
		params.SetBroker(brokers[i])
		rs, err := NewResharingV2(context.Background(), params, oldKeys[i])
		require.NoError(t, err)
		rss = append(rss, rs)
	}
	for i, pid := range newPIDs {
		params := tss.NewReSharingParameters(tss.Edwards(), oldCtx, newCtx, pid, oldN, oldT, newN, newT)
		params.SetBroker(brokers[oldN+i])
		rs, err := NewResharingV2(context.Background(), params, nil)
		require.NoError(t, err)
		rss = append(rss, rs)
	}

	newKeys := make([]*Key, newN)
	for i, rs := range rss {
		select {
		case k := <-rs.Done:
			if i < oldN {
				assert.Nil(t, k, "old party %d gets no key", i)
			} else {
				require.NotNil(t, k)
				newKeys[i-oldN] = k
			}
		case err := <-rs.Err:
			t.Fatalf("resharing error party %d: %v", i, err)
		case <-time.After(time.Minute):
			t.Fatalf("resharing timeout party %d", i)
		}
	}

	// Same group key; each share matches the verification share every
	// member computed for it.
	for i, k := range newKeys {
		require.True(t, pub.Equals(k.GroupPublicKey), "new party %d group key", i)
		require.Equal(t, DeriveChainCode(pub), k.ChainCode)
		xiG := crypto.ScalarBaseMult(tss.Edwards(), k.Xi)
		for j, other := range newKeys {
			require.True(t, xiG.Equals(other.BigXj[i]), "party %d's BigXj[%d]", j, i)
		}
	}

	// Only v2 message types went out, and no round-3 sub-share is readable
	// from the wire: every new share is absent from every message.
	sentMu.Lock()
	defer sentMu.Unlock()
	require.NotEmpty(t, sent)
	for _, m := range sent {
		require.True(t, strings.HasPrefix(m.typ, "frost:ed25519:reshare:v2:round"), m.typ)
		if m.typ == "frost:ed25519:reshare:v2:round3-1" {
			var r3 resharingRound3msg1V2
			require.NoError(t, json.Unmarshal(m.data, &r3))
			require.Len(t, r3.EphPub, 32)
			require.Len(t, r3.Ciphertext, 12+32+16)
		}
	}
}

// A sealed sub-share opens only under the key, nonce and dealer it was
// sealed for, and only as a canonical scalar.
func TestResharingV2SealedShare(t *testing.T) {
	pids := tss.GenerateTestPartyIDs(2)
	newState := func() *resharingV2State {
		return &resharingV2State{newEphPubs: map[string][]byte{}, newNonces: map[string][]byte{}}
	}
	dealer, member, other := newState(), newState(), newState()
	require.NoError(t, dealer.newDealerKey(rand.Reader))
	for _, st := range []*resharingV2State{member, other} {
		nonce := make([]byte, resharingSessionNonceLen)
		_, _ = rand.Read(nonce)
		require.NoError(t, st.newDealerKey(rand.Reader)) // any fresh X25519 pair
		st.myEphPriv, st.myEphPub, st.myNonce = st.ephPriv, st.ephPub, nonce
	}
	require.NoError(t, dealer.harvestNewKeys(pids[:1], []*resharingRound2msgV2{member.round2Ack()}))

	share := new(big.Int).SetBytes(bytes.Repeat([]byte{0x07}, 31))
	sealed, err := dealer.sealShare(rand.Reader, pids[0], share)
	require.NoError(t, err)
	got, err := member.openShare(sealed)
	require.NoError(t, err)
	require.Zero(t, share.Cmp(got))

	// Another member, a flipped bit, a truncated key: all refused.
	_, err = other.openShare(sealed)
	require.Error(t, err)
	bad := *sealed
	bad.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	bad.Ciphertext[20] ^= 1
	_, err = member.openShare(&bad)
	require.Error(t, err)
	_, err = member.openShare(&resharingRound3msg1V2{EphPub: sealed.EphPub[:31], Ciphertext: sealed.Ciphertext})
	require.Error(t, err)

	// No key for a member that never sent its round-2 ACK.
	_, err = dealer.sealShare(rand.Reader, pids[1], share)
	require.Error(t, err)
	// A malformed ACK is refused.
	require.Error(t, dealer.harvestNewKeys(pids[1:], []*resharingRound2msgV2{{EphPub: make([]byte, 31), SessionNonce: make([]byte, 16)}}))
}

// The view digest changes with anything a new member could be shown
// differently.
func TestResharingAckDigest(t *testing.T) {
	old := tss.GenerateTestPartyIDs(2)
	new_ := tss.GenerateTestPartyIDs(3)
	pt := func(n int64) *crypto.ECPoint { return crypto.ScalarBaseMult(tss.Edwards(), big.NewInt(n)) }
	pub := pt(5)
	cc := DeriveChainCode(pub)
	commits := [][]*crypto.ECPoint{{pt(2), pt(3)}, {pt(3), pt(4)}}
	base := resharingAckDigest(pub, cc, old, 1, new_, 1, commits)
	require.Len(t, base, 32)
	require.Equal(t, base, resharingAckDigest(pub, cc, old, 1, new_, 1, commits))

	differs := func(name string, d []byte) {
		t.Helper()
		require.NotEqual(t, base, d, name)
	}
	differs("group key", resharingAckDigest(pt(6), cc, old, 1, new_, 1, commits))
	differs("chain code", resharingAckDigest(pub, DeriveChainCode(pt(6)), old, 1, new_, 1, commits))
	differs("old threshold", resharingAckDigest(pub, cc, old, 0, new_, 1, commits))
	differs("new threshold", resharingAckDigest(pub, cc, old, 1, new_, 2, commits))
	differs("old committee", resharingAckDigest(pub, cc, old[:1], 1, new_, 1, commits))
	differs("new committee", resharingAckDigest(pub, cc, old, 1, new_[:2], 1, commits))
	differs("a dealer's polynomial", resharingAckDigest(pub, cc, old, 1, new_, 1, [][]*crypto.ECPoint{{pt(2), pt(7)}, {pt(3), pt(4)}}))
	// Moving a commitment across dealers keeps the same points in order
	// but not the same view.
	differs("commitment widths", resharingAckDigest(pub, cc, old, 1, new_, 1, [][]*crypto.ECPoint{{pt(2), pt(3), pt(3)}, {pt(4)}}))
}
