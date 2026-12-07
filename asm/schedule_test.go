package asm

import (
	"reflect"
	"strings"
	"testing"
)

func TestValidateCron(t *testing.T) {
	good := []string{"0 2 * * *", "*/15 * * * *", "0 2,14 * * 1-5", "30 3 1 */2 0", "0 0 * * 7", "5-10/2 * * * *"}
	for _, c := range good {
		if err := ValidateCron(c); err != nil {
			t.Errorf("ValidateCron(%q) = %v, want nil", c, err)
		}
	}
	bad := []string{"", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
		"a * * * *", "*/0 * * * *", "5/2 * * * *", "10-5 * * * *", "1,,2 * * * *", "@daily", "MON * * * *", "-1 * * * *"}
	for _, c := range bad {
		if err := ValidateCron(c); err == nil {
			t.Errorf("ValidateCron(%q) = nil, want an error", c)
		}
	}
}

func TestValidateWindow(t *testing.T) {
	for _, w := range [][2]string{{"01:00", "05:00"}, {"22:00", "04:00"}, {"00:00", "23:59"}} {
		if err := ValidateWindow(w[0], w[1]); err != nil {
			t.Errorf("ValidateWindow(%v) = %v", w, err)
		}
	}
	for _, w := range [][2]string{{"", "05:00"}, {"1:00", "05:00"}, {"24:00", "05:00"}, {"01:60", "05:00"}, {"02:00", "02:00"}, {"01:00", "x"}} {
		if err := ValidateWindow(w[0], w[1]); err == nil {
			t.Errorf("ValidateWindow(%v) = nil, want an error", w)
		}
	}
}

func TestValidateTimezone(t *testing.T) {
	if err := ValidateTimezone("UTC"); err != nil {
		t.Error(err)
	}
	for _, z := range []string{"", "Local", "local", "Mars/Olympus"} {
		if err := ValidateTimezone(z); err == nil {
			t.Errorf("ValidateTimezone(%q) = nil", z)
		}
	}
}

// CanonicalJSON round-trips through ParseScope and drops the wordlist.
func TestScopeCanonicalJSONRoundTrip(t *testing.T) {
	in := `
seed_domains: [Example.COM, example.org]
owned_cidrs: [203.0.113.0/24, 198.51.100.7/32]
owned_asns: [as64500]
exclusions:
  domains: [dev.example.com]
  cidrs: [203.0.113.128/25]
  ips: [203.0.113.200]
custom_ports: [8443, 8080]
wordlist: [www, mail]
sensitive_paths: [/.git/config]
`
	s, err := ParseScope([]byte(in), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wordlist") {
		t.Errorf("the canonical form carries a wordlist: %s", raw)
	}
	s2, err := ParseScope(raw, ScopeOptions{})
	if err != nil {
		t.Fatalf("ParseScope of %s: %v", raw, err)
	}
	s.Wordlist = nil
	if !reflect.DeepEqual(s, s2) {
		t.Errorf("round trip changed the scope:\n%+v\n%+v", s, s2)
	}
	raw2, _ := s2.CanonicalJSON()
	if string(raw) != string(raw2) {
		t.Errorf("canonical form is not stable:\n%s\n%s", raw, raw2)
	}
}
