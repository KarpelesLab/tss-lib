package dklstss

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/KarpelesLab/tss-lib/v2/crypto"
	"github.com/KarpelesLab/tss-lib/v2/crypto/schnorr"
	"github.com/KarpelesLab/tss-lib/v2/tss"
	"github.com/stretchr/testify/require"
)

// A dealer's constant-term proof holds only for its own key, session and
// whole commitment vector, and only in canonical form.
func TestConstantTermPoKBinding(t *testing.T) {
	ec := tss.S256()
	a0, a1 := big.NewInt(11), big.NewInt(13)
	vs := []*crypto.ECPoint{crypto.ScalarBaseMult(ec, a0), crypto.ScalarBaseMult(ec, a1)}
	flat := flattenPointXY(vs)
	dealer, ssid := big.NewInt(1), []byte("ssid")

	pok, err := schnorr.NewZKProof(constantTermPoKSession("tag", ssid, dealer, flat), a0, vs[0], rand.Reader)
	require.NoError(t, err)
	ax, ay, tt := pok.Alpha.X().Bytes(), pok.Alpha.Y().Bytes(), pok.T.Bytes()
	ok := func(tag string, ssid []byte, dealer *big.Int, vs []*crypto.ECPoint, flat [][]byte, tt []byte) bool {
		return verifyConstantTermPoK(ec, tag, ssid, dealer, vs, flat, ax, ay, tt)
	}

	require.True(t, ok("tag", ssid, dealer, vs, flat, tt))
	require.False(t, ok("other", ssid, dealer, vs, flat, tt), "another tag")
	require.False(t, ok("tag", []byte("other"), dealer, vs, flat, tt), "another session")
	require.False(t, ok("tag", ssid, big.NewInt(2), vs, flat, tt), "another dealer")

	// A different higher coefficient changes the bound commitment vector.
	vs2 := []*crypto.ECPoint{vs[0], crypto.ScalarBaseMult(ec, a0)}
	require.False(t, ok("tag", ssid, dealer, vs2, flattenPointXY(vs2), tt))
	// A proof for a constant term the dealer does not know.
	vs3 := []*crypto.ECPoint{vs[1], vs[1]}
	require.False(t, ok("tag", ssid, dealer, vs3, flattenPointXY(vs3), tt))

	// Non-canonical response (t + q), an off-curve α, no commitments.
	tPlusQ := new(big.Int).Add(pok.T, ec.Params().N).Bytes()
	require.False(t, ok("tag", ssid, dealer, vs, flat, tPlusQ))
	require.False(t, verifyConstantTermPoK(ec, "tag", ssid, dealer, vs, flat, ax, ax, tt))
	require.False(t, verifyConstantTermPoK(ec, "tag", ssid, dealer, nil, nil, ax, ay, tt))
	require.False(t, verifyConstantTermPoK(ec, "tag", ssid, dealer, vs, flat, nil, nil, nil))
}
