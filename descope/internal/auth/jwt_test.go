package auth

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/tests/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type keysServer struct {
	fetches atomic.Int32
	keys    string // JSON array content of the "keys" field
	fail    bool
	during  func() // runs while the fetch is in flight
}

func (s *keysServer) do(r *http.Request) (*http.Response, error) {
	if strings.HasPrefix(r.URL.Path, "/v3/keys/") {
		s.fetches.Add(1)
	}
	if s.during != nil {
		s.during()
	}
	if s.fail {
		return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"keys":[%s]}`, s.keys)))}, nil
}

func newKeysTestProvider(s *keysServer) (*Provider, *time.Time) {
	client := api.NewClient(api.ClientParams{ProjectID: "a", DefaultClient: mocks.NewTestClient(s.do)})
	p := NewProvider(client, &AuthParams{ProjectID: "a"})
	clock := time.Now()
	p.now = func() time.Time { return clock }
	return p, &clock
}

var otherPublicKey = strings.Replace(publicKey, `"kid":"testkey"`, `"kid":"other"`, 1)

func TestKeySetRefreshedAfterTTL(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, clock := newKeysTestProvider(s)

	_, err := ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
	*clock = clock.Add(keySetTTL - time.Second)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
	require.EqualValues(t, 1, s.fetches.Load())

	// the key is no longer published, so it stays valid until the TTL passes
	s.keys = otherPublicKey
	*clock = clock.Add(time.Second)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.ErrorIs(t, err, descope.ErrPublicKey)
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestUnknownKeyIDFetchCooldown(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, clock := newKeysTestProvider(s)

	_, err := p.findKey("unknown")
	require.ErrorIs(t, err, descope.ErrPublicKey)
	require.EqualValues(t, 1, s.fetches.Load())
	*clock = clock.Add(keyFetchCooldown - time.Second)
	_, err = p.findKey("unknown2")
	require.ErrorIs(t, err, descope.ErrPublicKey)
	assert.Contains(t, err.Error(), "does not exist")
	require.EqualValues(t, 1, s.fetches.Load())

	*clock = clock.Add(time.Second)
	_, err = p.findKey("unknown")
	require.ErrorIs(t, err, descope.ErrPublicKey)
	require.EqualValues(t, 2, s.fetches.Load())

	// known keys are still served during the cooldown
	key, err := p.findKey("testkey")
	require.NoError(t, err)
	require.NotNil(t, key)
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestKeySetKeptOnFailedRefresh(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, clock := newKeysTestProvider(s)
	_, err := ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)

	s.fail = true
	*clock = clock.Add(keySetTTL)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
	require.EqualValues(t, 2, s.fetches.Load())

	// retries are limited by the cooldown, and the set stays eligible for a refresh
	_, err = ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
	require.EqualValues(t, 2, s.fetches.Load())
	*clock = clock.Add(keyFetchCooldown)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
	require.EqualValues(t, 3, s.fetches.Load())

	// a failed fetch does not hold back the next unknown key id
	_, err = p.findKey("unknown")
	require.Error(t, err)
	require.EqualValues(t, 4, s.fetches.Load())
	_, err = p.findKey("unknown")
	require.Error(t, err)
	require.EqualValues(t, 5, s.fetches.Load())

	s.fail = false
	s.keys = otherPublicKey
	*clock = clock.Add(keyFetchCooldown)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.ErrorIs(t, err, descope.ErrPublicKey)
}

func TestFailedFirstFetchRetriedImmediately(t *testing.T) {
	s := &keysServer{keys: publicKey, fail: true}
	p, _ := newKeysTestProvider(s)
	_, err := ValidateJWT(jwtTokenValid, p)
	require.ErrorIs(t, err, descope.ErrPublicKey)
	require.EqualValues(t, 1, s.fetches.Load())

	s.fail = false
	_, err = ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestConcurrentUnknownKeyIDFetchOnce(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, _ := newKeysTestProvider(s)

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.findKey("unknown")
			assert.ErrorIs(t, err, descope.ErrPublicKey)
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, s.fetches.Load())
}

func TestCachedKeyServedWhileFetchInFlight(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, clock := newKeysTestProvider(s)
	_, err := p.findKey("testkey")
	require.NoError(t, err)

	*clock = clock.Add(keySetTTL)
	release := make(chan struct{})
	s.during = func() { <-release }
	fetchDone := make(chan struct{})
	go func() {
		defer close(fetchDone)
		_, _ = p.findKey("unknown")
	}()
	require.Eventually(t, func() bool { return s.fetches.Load() == 2 }, time.Second, time.Millisecond)

	validated := make(chan error, 1)
	go func() {
		_, err := ValidateJWT(jwtTokenValid, p)
		validated <- err
	}()
	select {
	case err = <-validated:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("validation of a cached key waited for the in-flight fetch")
	}
	close(release)
	<-fetchDone
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestSlowFailedRefreshDelaysNextRefresh(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, clock := newKeysTestProvider(s)
	_, err := p.findKey("testkey")
	require.NoError(t, err)

	// the refresh fails after taking longer than keyFetchCooldown
	*clock = clock.Add(keySetTTL)
	s.fail = true
	s.during = func() { *clock = clock.Add(2 * keyFetchCooldown) }
	_, err = p.findKey("testkey")
	require.NoError(t, err)
	_, err = p.findKey("testkey")
	require.NoError(t, err)
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestCachedKeysNotUsedAfterMaxStaleAge(t *testing.T) {
	s := &keysServer{keys: publicKey}
	p, clock := newKeysTestProvider(s)
	_, err := ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)

	s.fail = true
	start := *clock
	for _, age := range []time.Duration{keySetTTL, keyMaxStaleAge - time.Second} {
		*clock = start.Add(age)
		_, err = ValidateJWT(jwtTokenValid, p)
		require.NoError(t, err, age)
	}
	*clock = start.Add(keyMaxStaleAge)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.Error(t, err)
	// past keyMaxStaleAge a kid from the old set still waits keyFetchCooldown after a failed attempt
	fetches := s.fetches.Load()
	_, err = p.findKey("testkey")
	require.Error(t, err)
	require.Equal(t, fetches, s.fetches.Load())

	s.fail = false
	*clock = clock.Add(keyFetchCooldown)
	_, err = ValidateJWT(jwtTokenValid, p)
	require.NoError(t, err)
}

func TestEmptyKeysResponseKeepsKeySet(t *testing.T) {
	for _, body := range []string{`{}`, `{"keys":[]}`, `{"keys":[{"kty":"bogus"}]}`} {
		s := &keysServer{keys: publicKey}
		p, clock := newKeysTestProvider(s)
		_, err := p.findKey("testkey")
		require.NoError(t, err)

		p.client = api.NewClient(api.ClientParams{ProjectID: "a", DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/v3/") {
				s.fetches.Add(1)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})})
		*clock = clock.Add(keySetTTL)
		key, err := p.findKey("testkey")
		require.NoError(t, err, body)
		require.NotNil(t, key)
		require.EqualValues(t, 2, s.fetches.Load())

		// the failed refresh is not a successful fetch: an unknown kid is retried right away
		_, err = p.findKey("unknown")
		require.ErrorIs(t, err, descope.ErrPublicKey)
		require.EqualValues(t, 3, s.fetches.Load())
	}
}

func TestEmptyFirstKeysResponseIsFailedFetch(t *testing.T) {
	s := &keysServer{}
	p, _ := newKeysTestProvider(s)
	_, err := p.findKey("testkey")
	require.ErrorIs(t, err, descope.ErrPublicKey)
	assert.Contains(t, err.Error(), "No public keys")

	s.keys = publicKey
	_, err = p.findKey("testkey")
	require.NoError(t, err)
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestWaitersShareFailedFetch(t *testing.T) {
	s := &keysServer{fail: true}
	p, _ := newKeysTestProvider(s)
	release := make(chan struct{})
	s.during = func() { <-release }

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.findKey("unknown")
			assert.Error(t, err)
		}()
	}
	require.Eventually(t, func() bool { return s.fetches.Load() == 1 }, time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond) // let the other callers queue on the fetch
	close(release)
	wg.Wait()
	require.EqualValues(t, 1, s.fetches.Load())

	// a later separate lookup fetches again
	_, err := p.findKey("unknown")
	require.Error(t, err)
	require.EqualValues(t, 2, s.fetches.Load())
}

func TestStaticKeyIgnoresFetchedKeys(t *testing.T) {
	s := &keysServer{keys: otherPublicKey}
	client := api.NewClient(api.ClientParams{ProjectID: "a", DefaultClient: mocks.NewTestClient(s.do)})
	p := NewProvider(client, &AuthParams{ProjectID: "a", PublicKey: publicKey})
	key, err := p.findKey("testkey")
	require.NoError(t, err)
	require.NotNil(t, key)
	_, err = p.findKey("other")
	require.ErrorIs(t, err, descope.ErrPublicKey)
	require.EqualValues(t, 0, s.fetches.Load())
}
