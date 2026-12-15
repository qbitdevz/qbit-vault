package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
)

// An EC private key written with the curve's full domain (RFC 3279
// ECParameters, "explicit" parameters) instead of its OID: LibreSSL's
// `ssh-keygen -m PKCS8` on macOS makes one, and the standard library refuses it
// (x509: unknown elliptic curve / unsupported elliptic curve). ssh-import
// (odd/tasks/ssh-keys.md S2) reads it when the domain is exactly P-256, P-384
// or P-521; any other domain is refused. Errors carry no key bytes.

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidPrimeField  = asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}
	oidNamedCurves = map[string]elliptic.Curve{
		"1.2.840.10045.3.1.7": elliptic.P256(),
		"1.3.132.0.34":        elliptic.P384(),
		"1.3.132.0.35":        elliptic.P521(),
	}
)

var errExplicitEC = errors.New("not a supported EC private key")

type ecPKCS8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue `asn1:"optional,tag:0"`
}

// ecSEC1 is RFC 5915 ECPrivateKey with the parameters kept raw.
type ecSEC1 struct {
	Version    int
	PrivateKey []byte
	Parameters asn1.RawValue  `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,explicit,tag:1"`
}

type ecFieldID struct {
	Type  asn1.ObjectIdentifier
	Prime *big.Int
}

type ecCurveCoeffs struct {
	A, B []byte
	Seed asn1.BitString `asn1:"optional"`
}

type ecDomain struct {
	Version  int
	FieldID  ecFieldID
	Curve    ecCurveCoeffs
	Base     []byte
	Order    *big.Int
	Cofactor *big.Int `asn1:"optional"`
}

// parseECWithDomain reads the first PEM block of text when it is an
// unencrypted PKCS#8 "PRIVATE KEY" or SEC1 "EC PRIVATE KEY" whose curve is
// given as a full domain (or, harmlessly, by name). It decodes the block again
// and wipes every buffer it makes.
func parseECWithDomain(text []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(text)
	if block == nil {
		return nil, errExplicitEC
	}
	defer clear(block.Bytes)
	var inner []byte
	var curve elliptic.Curve
	switch block.Type {
	case "PRIVATE KEY":
		var p ecPKCS8
		if rest, err := asn1.Unmarshal(block.Bytes, &p); err != nil || len(rest) != 0 {
			return nil, errExplicitEC
		}
		defer clear(p.PrivateKey)
		if p.Version != 0 || !p.Algo.Algorithm.Equal(oidECPublicKey) {
			return nil, errExplicitEC
		}
		c, err := curveOf(p.Algo.Parameters.FullBytes)
		if err != nil {
			return nil, err
		}
		curve = c
		inner = p.PrivateKey
	case "EC PRIVATE KEY":
		inner = block.Bytes
	default:
		return nil, errExplicitEC
	}
	var k ecSEC1
	if rest, err := asn1.Unmarshal(inner, &k); err != nil || len(rest) != 0 {
		return nil, errExplicitEC
	}
	defer clear(k.PrivateKey)
	if k.Version != 1 {
		return nil, errExplicitEC
	}
	if len(k.Parameters.FullBytes) > 0 {
		c, err := curveOf(k.Parameters.Bytes)
		if err != nil {
			return nil, err
		}
		if curve != nil && curve != c {
			return nil, errExplicitEC
		}
		curve = c
	}
	if curve == nil {
		return nil, errExplicitEC
	}
	size := (curve.Params().BitSize + 7) / 8
	if len(k.PrivateKey) == 0 || len(k.PrivateKey) > size {
		return nil, errExplicitEC
	}
	d := make([]byte, size)
	defer clear(d)
	copy(d[size-len(k.PrivateKey):], k.PrivateKey)
	key, err := ecdsa.ParseRawPrivateKey(curve, d)
	if err != nil {
		return nil, errExplicitEC
	}
	if len(k.PublicKey.Bytes) > 0 {
		pub, err := key.PublicKey.Bytes()
		if err != nil || !bytes.Equal(pub, k.PublicKey.Bytes) {
			wipeRawKey(key)
			return nil, errExplicitEC
		}
	}
	return key, nil
}

// curveOf names the curve of a DER EC parameters value: an OID of P-256,
// P-384 or P-521, or a full domain equal to one of them.
func curveOf(der []byte) (elliptic.Curve, error) {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(der, &oid); err == nil && len(rest) == 0 {
		if c, ok := oidNamedCurves[oid.String()]; ok {
			return c, nil
		}
		return nil, errExplicitEC
	}
	var dom ecDomain
	if rest, err := asn1.Unmarshal(der, &dom); err != nil || len(rest) != 0 {
		return nil, errExplicitEC
	}
	if dom.Version != 1 || !dom.FieldID.Type.Equal(oidPrimeField) || dom.FieldID.Prime == nil || dom.Order == nil {
		return nil, errExplicitEC
	}
	if dom.Cofactor != nil && dom.Cofactor.Cmp(big.NewInt(1)) != 0 {
		return nil, errExplicitEC
	}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		if sameDomain(c.Params(), &dom) {
			return c, nil
		}
	}
	return nil, errExplicitEC
}

// sameDomain compares p, a (= p-3), b, the base point and the order exactly.
func sameDomain(p *elliptic.CurveParams, d *ecDomain) bool {
	if d.FieldID.Prime.Cmp(p.P) != 0 || d.Order.Cmp(p.N) != 0 {
		return false
	}
	a := new(big.Int).Sub(p.P, big.NewInt(3))
	if new(big.Int).SetBytes(d.Curve.A).Cmp(a) != 0 || new(big.Int).SetBytes(d.Curve.B).Cmp(p.B) != 0 {
		return false
	}
	size := (p.BitSize + 7) / 8
	if len(d.Base) != 1+2*size || d.Base[0] != 4 {
		return false
	}
	gx := new(big.Int).SetBytes(d.Base[1 : 1+size])
	gy := new(big.Int).SetBytes(d.Base[1+size:])
	return gx.Cmp(p.Gx) == 0 && gy.Cmp(p.Gy) == 0
}
