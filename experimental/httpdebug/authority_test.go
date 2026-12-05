package httpdebug

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestMITMAuthorityIdentityKeyMismatchAndExpiringSingleHostLeaves(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := GenerateCA(key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := loadAuthority(pem, key)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.issuer)
	ca.leaves["expired.test"] = &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(-time.Hour)}}
	for _, host := range []string{"origin.test", "127.0.0.1", "::1"} {
		leaf, err := ca.leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool}); err != nil {
			t.Fatal(err)
		}
		if leaf.Leaf.IsCA || leaf.Leaf.NotAfter.After(ca.issuer.NotAfter) || leaf.Leaf.NotAfter.After(time.Now().Add(13*time.Hour)) {
			t.Fatal("invalid leaf constraints")
		}
		if err = leaf.Leaf.VerifyHostname("unrelated.test"); err == nil {
			t.Fatal("leaf covers another origin")
		}
	}
	first, _ := ca.leaf("origin.test")
	second, _ := ca.leaf("ORIGIN.test.")
	if first != second {
		t.Fatal("leaf cache not reused")
	}
	for i := 0; i < 129; i++ {
		if _, err = ca.leaf(fmt.Sprintf("host%d.test", i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(ca.leaves) != 132 || ca.leaves["origin.test"] != first || ca.leaves["expired.test"] != nil {
		t.Fatal("leaf cache must expire old certificates before reaching its capacity")
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPEM, err := GenerateCA(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ParseCA(otherPEM)
	if ca.issuer.Subject.String() == other.Subject.String() {
		t.Fatal("independent installations have the same CA identity")
	}
	if _, err = loadAuthority(pem, otherKey); err == nil {
		t.Fatal("mismatched signing key accepted")
	}
	if _, err = ParseCA(pem + otherPEM); err == nil {
		t.Fatal("multiple public certificates accepted")
	}
	if _, err = GenerateCA(nil); err == nil {
		t.Fatal("missing platform key accepted")
	}
}

func TestMITMAuthorityBoundsCacheAndCancelsQueuedSigner(t *testing.T) {
	e, _, _ := mitmEngine(t, Config{})
	ca := e.ca
	leaf, err := ca.leaf("keep.test")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxCachedMITMLeaves-1; i++ {
		name := fmt.Sprintf("cold-%d.test", i)
		ca.leaves[name] = leaf
		ca.used[name] = uint64(i + 1)
	}
	ca.clock = maxCachedMITMLeaves
	if ca.cached("keep.test") != leaf {
		t.Fatal("cache lost current leaf")
	}
	if _, err = ca.leaf("new.test"); err != nil {
		t.Fatal(err)
	}
	if len(ca.leaves) != maxCachedMITMLeaves || ca.leaves["keep.test"] != leaf || ca.leaves["cold-0.test"] != nil {
		t.Fatal("LRU did not retain recently used leaves within capacity")
	}
	ca.signing <- struct{}{}
	defer func() { <-ca.signing }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := ca.leafContext(ctx, "cancelled.test"); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled handshake waited for the platform signer")
	}
}
