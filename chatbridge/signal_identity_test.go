package chatbridge

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/signalsidecar"
)

// IdentityTrust of the scripted sidecar: the real route, a scripted answer.
func (b *sidecarBackend) IdentityTrust(_ context.Context, _, uuid string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.trustErr != nil {
		return "", b.trustErr
	}
	if s, ok := b.trust[uuid]; ok {
		return s, nil
	}
	return signalsidecar.TrustUnknown, nil
}

func TestSignalIdentityTrustReadsTheSidecarAndFailsClosed(t *testing.T) {
	tr, b := sigRig(t)
	b.trust = map[string]string{sigPeer: signalsidecar.TrustTrusted, sigOther: signalsidecar.TrustChanged}
	ctx := context.Background()
	for uuid, want := range map[string]Trust{sigPeer: TrustTrusted, sigOther: TrustChanged, sigACI: TrustUnknown} {
		if got, err := tr.IdentityTrust(ctx, nil, uuid); err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", uuid, got, err, want)
		}
	}
	// A number, an upper-case id and garbage never reach the sidecar.
	for _, bad := range []string{"+15555550102", strings.ToUpper(sigPeer), "", "x"} {
		if got, err := tr.IdentityTrust(ctx, nil, bad); err == nil || got == TrustTrusted {
			t.Errorf("%q: %q, %v", bad, got, err)
		}
	}
	// A failed read is an error and never a state.
	b.mu.Lock()
	b.trustErr = errors.New("signal-cli is gone")
	b.mu.Unlock()
	if got, err := tr.IdentityTrust(ctx, nil, sigPeer); err == nil || got == TrustTrusted {
		t.Fatalf("failed read: %q, %v", got, err)
	}
	b.mu.Lock()
	b.trustErr = nil
	b.refusal = signalsidecar.RefuseNotConfirmed
	b.mu.Unlock()
	if got, err := tr.IdentityTrust(ctx, nil, sigPeer); err == nil || got == TrustTrusted {
		t.Fatalf("unconfirmed account: %q, %v", got, err)
	}
}
