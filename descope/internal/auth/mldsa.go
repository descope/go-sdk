package auth

import (
	"encoding/base64"
	"encoding/json"

	"filippo.io/mldsa"
	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

const akpKeyType = "AKP"

var mldsa44 = jwa.NewSignatureAlgorithm("ML-DSA-44")

func init() {
	if err := jws.RegisterVerifier(mldsa44, mldsa44Verifier{}); err != nil {
		panic(err) // notest
	}
}

type mldsa44Verifier struct{}

func (mldsa44Verifier) Verify(key any, payload, signature []byte) error {
	publicKey, ok := key.(*mldsa.PublicKey)
	if !ok || publicKey.Parameters() != mldsa.MLDSA44() {
		return descope.ErrPublicKey.WithMessage("ML-DSA-44 verification requires an ML-DSA-44 public key")
	}
	return mldsa.Verify(publicKey, payload, signature, nil)
}

type mldsaKey struct {
	jwk.Key
	publicKey *mldsa.PublicKey
}

type akpJWK struct {
	Kty  string          `json:"kty"`
	Alg  string          `json:"alg"`
	Pub  string          `json:"pub"`
	Priv json.RawMessage `json:"priv"`
}

func parseMLDSAKey(unsupportedKey jwk.Key) (*mldsaKey, error) {
	raw, err := utils.Marshal(unsupportedKey)
	if err != nil {
		return nil, err // notest
	}
	var akp akpJWK
	if err := utils.Unmarshal(raw, &akp); err != nil {
		return nil, err // notest
	}
	if akp.Kty != akpKeyType || akp.Alg != mldsa44.String() || len(akp.Priv) > 0 {
		return nil, descope.ErrPublicKey.WithMessage("Unsupported key: kty %s, alg %s", akp.Kty, akp.Alg)
	}
	pub, err := base64.RawURLEncoding.DecodeString(akp.Pub)
	if err != nil {
		return nil, err
	}
	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), pub)
	if err != nil {
		return nil, err
	}
	return &mldsaKey{Key: unsupportedKey, publicKey: publicKey}, nil
}

func isMLDSAToken(token string) bool {
	msg, err := jws.ParseString(token)
	if err != nil || len(msg.Signatures()) == 0 {
		return false
	}
	alg, _ := msg.Signatures()[0].ProtectedHeaders().Algorithm()
	return alg.String() == mldsa44.String()
}
