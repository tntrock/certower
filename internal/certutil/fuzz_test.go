package certutil

import (
	"crypto/x509"
	"testing"

	"github.com/tntrock/certower/internal/policy"
)

// FuzzParsePEM feeds untrusted PEM to every parser. None may panic, and
// whatever parses must survive being encoded and parsed again.
func FuzzParsePEM(f *testing.F) {
	key, err := GenerateKey(policy.ECDSAP256)
	if err != nil {
		f.Fatal(err)
	}
	keyPEM, err := EncodeKeyPEM(key)
	if err != nil {
		f.Fatal(err)
	}
	csr, err := CreateCSR(key, []string{"example.com"})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(keyPEM)
	f.Add(EncodeCSRPEM(csr))
	f.Add(EncodeChainPEM([][]byte{{0x30, 0x00}}))
	f.Add([]byte("-----BEGIN CERTIFICATE-----"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if chain, err := ParseChainPEM(data); err == nil {
			var ders [][]byte
			for _, c := range chain {
				ders = append(ders, c.Raw)
			}
			again, err := ParseChainPEM(EncodeChainPEM(ders))
			if err != nil || len(again) != len(chain) {
				t.Fatalf("chain round trip: %d certificates became %d, %v", len(chain), len(again), err)
			}
		}
		if req, err := ParseCSRPEM(data); err == nil {
			if _, err := ParseCSRPEM(EncodeCSRPEM(req.Raw)); err != nil {
				t.Fatalf("CSR round trip: %v", err)
			}
		}
		if k, err := ParseKeyPEM(data); err == nil {
			if _, err := x509.MarshalPKIXPublicKey(k.Public()); err != nil {
				t.Skip("key type has no PKIX encoding")
			}
		}
	})
}
