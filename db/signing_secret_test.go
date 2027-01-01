package db

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func TestSigningSecretCreatedOnOpenAndStable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	a, err := d.SigningSecret()
	if err != nil || len(a) < SigningSecretBytes {
		t.Fatalf("Open did not leave a usable secret: len=%d err=%v", len(a), err)
	}
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if b, _ := d2.SigningSecret(); !bytes.Equal(a, b) {
		t.Fatal("a second Open changed the secret")
	}
}

func TestSigningSecretMissingAndMalformedRefuse(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	orig, ok, _ := d.GetSetting(SigningSecretSetting)
	defer func() {
		if ok {
			_ = d.SetSetting(SigningSecretSetting, orig)
		}
	}()
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, SigningSecretSetting); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SigningSecret(); !errors.Is(err, ErrSigningSecretMissing) {
		t.Fatalf("missing: %v", err)
	}
	for _, v := range []string{"", "zz", "abcd", string(bytes.Repeat([]byte("a"), 62))} {
		if err := d.SetSetting(SigningSecretSetting, v); err != nil {
			t.Fatal(err)
		}
		if b, err := d.SigningSecret(); err == nil || b != nil {
			t.Fatalf("value %q accepted", v)
		}
	}
}

func TestEnsureSigningSecretConcurrent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	orig, ok, _ := d.GetSetting(SigningSecretSetting)
	defer func() {
		if ok {
			_ = d.SetSetting(SigningSecretSetting, orig)
		}
	}()
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, SigningSecretSetting); err != nil {
		t.Fatal(err)
	}
	const n = 24
	got := make([][]byte, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := d.EnsureSigningSecret(); err == nil {
				got[i], _ = d.SigningSecret()
			}
		}(i)
	}
	wg.Wait()
	for i := range got {
		if len(got[i]) < SigningSecretBytes || !bytes.Equal(got[i], got[0]) {
			t.Fatalf("goroutine %d read another secret", i)
		}
	}
}
