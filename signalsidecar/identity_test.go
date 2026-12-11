package signalsidecar

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const idUUID = "7c1f6a5e-2b34-4d1e-9a07-3f6b8c2d9e10"

func TestTrustFromIdentitiesFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		list []Identity
		want string
	}{
		{"verified", []Identity{{UUID: idUUID, TrustLevel: "TRUSTED_VERIFIED"}}, TrustTrusted},
		{"first use", []Identity{{UUID: idUUID, TrustLevel: "TRUSTED_UNVERIFIED"}}, TrustTrusted},
		{"changed key", []Identity{{UUID: idUUID, TrustLevel: "UNTRUSTED"}}, TrustChanged},
		{"old key trusted, new key untrusted", []Identity{{UUID: idUUID, TrustLevel: "TRUSTED_UNVERIFIED"}, {UUID: idUUID, TrustLevel: "UNTRUSTED"}}, TrustChanged},
		{"other account only", []Identity{{UUID: "00000000-0000-4000-8000-000000000000", TrustLevel: "TRUSTED_VERIFIED"}}, TrustUnknown},
		{"empty list", nil, TrustUnknown},
		{"unknown level", []Identity{{UUID: idUUID, TrustLevel: "SOMETHING_NEW"}}, TrustUnknown},
		{"empty level", []Identity{{UUID: idUUID}}, TrustUnknown},
		{"other account untrusted does not taint this one", []Identity{{UUID: idUUID, TrustLevel: "TRUSTED_VERIFIED"}, {UUID: "00000000-0000-4000-8000-000000000000", TrustLevel: "UNTRUSTED"}}, TrustTrusted},
	}
	for _, c := range cases {
		if got := trustFromIdentities(c.list, idUUID); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestListIdentitiesNeedsAnAccountAndUsesFixedParameters(t *testing.T) {
	c, s := newPipeClient(t, ClientOptions{})
	if _, err := c.ListIdentities(context.Background(), ""); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("no account: %v", err)
	}
	go func() {
		r := s.readReq()
		if r.Method != "listIdentities" || string(r.Params) != `{"account":"+15555550101"}` {
			t.Errorf("sent %s %s", r.Method, r.Params)
		}
		// Fields the sidecar does not keep are in the answer on purpose.
		s.result(r.ID, `[{"number":"+15555550102","uuid":"`+idUUID+`","fingerprint":"aa","safetyNumber":"123","trustLevel":"UNTRUSTED","addedTimestamp":1}]`)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := c.ListIdentities(ctx, "+15555550101")
	if err != nil || len(got) != 1 || got[0] != (Identity{UUID: idUUID, TrustLevel: "UNTRUSTED"}) {
		t.Fatalf("got %+v, %v", got, err)
	}
}

type identityBackend struct {
	*fakeBackend
	state string
	err   error
	asked []string
}

func (b *identityBackend) IdentityTrust(_ context.Context, account, uuid string) (string, error) {
	b.asked = append(b.asked, account+" "+uuid)
	return b.state, b.err
}

func newIdentityRig(t *testing.T, b *identityBackend) *apiRig {
	t.Helper()
	sink := &apiLogSink{}
	sock := filepath.Join(privateDir(t), "api.sock")
	ln, err := ListenSocket(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: NewAPI(b, sink.logf), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}
	t.Cleanup(func() { tr.CloseIdleConnections(); srv.Close() })
	return &apiRig{b: b.fakeBackend, log: sink, http: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
}

func TestIdentityRouteAnswersTheStateOnly(t *testing.T) {
	b := &identityBackend{fakeBackend: newFakeBackend(), state: TrustChanged}
	r := newIdentityRig(t, b)
	code, _, body := r.do(t, "GET", "/v1/identity?uuid="+idUUID, nil)
	if code != 200 || string(body) != `{"state":"changed"}` {
		t.Fatalf("%d %s", code, body)
	}
	if len(b.asked) != 1 || b.asked[0] != apiNumber+" "+idUUID {
		t.Fatalf("asked %v", b.asked)
	}
}

func TestIdentityRouteRefusesBadQueriesRefusalsAndFailedReads(t *testing.T) {
	b := &identityBackend{fakeBackend: newFakeBackend(), state: TrustTrusted}
	r := newIdentityRig(t, b)
	for _, q := range []string{"", "?uuid=", "?uuid=ABC", "?uuid=" + strings.ToUpper(idUUID), "?uuid=" + idUUID + "&uuid=" + idUUID,
		"?uuid=" + idUUID + "&x=1", "?uuid=%2B15555550102", "?number=%2B15555550102"} {
		if code, _, _ := r.do(t, "GET", "/v1/identity"+q, nil); code != 400 {
			t.Fatalf("query %q: %d", q, code)
		}
	}
	if len(b.asked) != 0 {
		t.Fatalf("signal-cli was asked for a bad query: %v", b.asked)
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if code, h, _ := r.do(t, m, "/v1/identity?uuid="+idUUID, nil); code != 405 || h.Get("Allow") != "GET" {
			t.Fatalf("%s: %d", m, code)
		}
	}
	b.fakeBackend.refusal = RefuseNotConfirmed
	if code, _, _ := r.do(t, "GET", "/v1/identity?uuid="+idUUID, nil); code != 400 {
		t.Fatalf("unconfirmed account: %d", code)
	}
	b.fakeBackend.refusal = RefuseNone
	b.err = errors.New("signal-cli says +15555550102 is broken")
	code, _, body := r.do(t, "GET", "/v1/identity?uuid="+idUUID, nil)
	if code != 502 || strings.Contains(string(body), "trusted") || strings.Contains(string(body), "5555550102") {
		t.Fatalf("failed read: %d %s", code, body)
	}
	if strings.Contains(r.log.all(), "5555550102") || strings.Contains(r.log.all(), idUUID) {
		t.Fatalf("the log names an account: %s", r.log.all())
	}
}

func TestIdentityRouteIs404ForABackendWithoutIdentities(t *testing.T) {
	r := newAPIRig(t)
	if code, _, body := r.do(t, "GET", "/v1/identity?uuid="+idUUID, nil); code != 404 || len(body) != 0 {
		t.Fatalf("%d %q", code, body)
	}
}
