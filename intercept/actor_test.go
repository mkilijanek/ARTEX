package intercept

import (
	"errors"
	"strings"
	"testing"
)

func TestApproverRefIsKeyedStableAndHidesTheID(t *testing.T) {
	key := []byte("0123456789abcdef-test-key")
	const uuid = "7c1f6a5e-2b34-4d1e-9a07-3f6b8c2d9e10"
	ref := ApproverRef(key, uuid)
	if !validApproverRef(ref) {
		t.Fatalf("reference %q is not 32 lower-case hex characters", ref)
	}
	if again := ApproverRef(key, "  "+strings.ToUpper(uuid)+" "); again != ref {
		t.Fatalf("case and spaces change the reference: %q vs %q", again, ref)
	}
	if other := ApproverRef([]byte("another-key-16-bytes!"), uuid); other == ref {
		t.Fatal("a different key gives the same reference")
	}
	if other := ApproverRef(key, "00000000-0000-4000-8000-000000000000"); other == ref {
		t.Fatal("a different id gives the same reference")
	}
}

func TestApproverRefRefusesWeakInput(t *testing.T) {
	if ApproverRef(nil, "uuid") != "" || ApproverRef([]byte("short"), "uuid") != "" || ApproverRef([]byte("0123456789abcdef"), " ") != "" {
		t.Fatal("a missing key, a short key or an empty id produced a reference")
	}
}

func TestActorValidation(t *testing.T) {
	ref := ApproverRef([]byte("0123456789abcdef"), "u")
	cases := []struct {
		name string
		a    Actor
		ok   bool
	}{
		{"web", Actor{Via: ViaWeb}, true},
		{"web with a chat reference", Actor{Via: ViaWeb, ApproverRef: ref}, false},
		{"web with an account", Actor{Via: ViaWeb, ApproverRef: WebApproverRef(7)}, true},
		{"web with a user name", Actor{Via: ViaWeb, ApproverRef: "user:admin"}, false},
		{"web with a bare number", Actor{Via: ViaWeb, ApproverRef: "7"}, false},
		{"telegram", Actor{Via: ViaTelegram, ApproverRef: ref}, true},
		{"telegram without approver", Actor{Via: ViaTelegram}, false},
		{"signal", Actor{Via: ViaSignal, ApproverRef: ref}, true},
		{"signal group", Actor{Via: ViaSignalGroup, ApproverRef: ref}, true},
		{"signal without approver", Actor{Via: ViaSignal}, false},
		{"signal with a raw phone number", Actor{Via: ViaSignal, ApproverRef: "+48123456789"}, false},
		{"signal with an upper-case reference", Actor{Via: ViaSignal, ApproverRef: strings.ToUpper(ref)}, false},
		{"unknown channel", Actor{Via: "telegram", ApproverRef: ref}, false},
		{"web channel with a chat via", Actor{Via: "chat:web", ApproverRef: ref}, false},
		{"zero value", Actor{}, false},
	}
	for _, c := range cases {
		err := c.a.validate()
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrBadActor) {
			t.Errorf("%s: err = %v, want ErrBadActor", c.name, err)
		}
	}
}

func TestChatRefDiffersFromApproverRef(t *testing.T) {
	key := []byte("0123456789abcdef-test-key")
	if ChatRef(key, "x") == ApproverRef(key, "x") || ChatRef(key, "x") == "" {
		t.Fatal("chat and approver references must be distinct and non-empty")
	}
	if WebApproverRef(0) != "" || WebApproverRef(-3) != "" {
		t.Fatal("a missing account must give no reference")
	}
}
