package asm

import "testing"

func TestNormalizeOfflineAPIOperations(t *testing.T) {
	data := []byte(`{"openapi":"3.1.0","servers":[{"url":"https://ignored.example.test"}],"paths":{"/b":{"get":{}},"/A":{"get":{},"post":{}},"/secret":{"get":{}},"/override":{"servers":[],"get":{}},"/ref":{"$ref":"https://ignored.example.test/spec"}}}`)
	limits := OfflineAPIJSONLimits{MaxBytes: 4096, MaxDepth: 16, MaxNodes: 256}
	origin := APIOriginIdentity{ScheduleID: 1, Scheme: "https", Host: "approved.example.test"}
	approve := func(path string) bool { return path != "/secret" }
	got, err := NormalizeOfflineAPIOperations(data, limits, origin, 10, approve)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Partial || got.Origin.Host != origin.Host || len(got.Operations) != 3 {
		t.Fatal("unexpected normalized operation coverage")
	}
	if got.Operations[0].Path != "/A" || got.Operations[0].Method != "GET" ||
		got.Operations[1].Method != "POST" || got.Operations[2].Path != "/b" ||
		got.Operations[0].ID == got.Operations[1].ID {
		t.Fatal("unexpected operation ordering or identity")
	}
	replay, err := NormalizeOfflineAPIOperations(data, limits, origin, 10, approve)
	if err != nil || len(replay.Operations) != 3 || replay.Operations[0] != got.Operations[0] {
		t.Fatal("unstable operation identity")
	}
	bounded, err := NormalizeOfflineAPIOperations(data, limits, origin, 1, approve)
	if err != nil || len(bounded.Operations) != 1 || !bounded.Partial {
		t.Fatal("operation limit not enforced")
	}
	if _, err := NormalizeOfflineAPIOperations(data, limits, origin, 10, nil); err == nil {
		t.Fatal("missing approval policy accepted")
	}
	if _, err := NormalizeOfflineAPIOperations([]byte(`{"openapi":"3.2.0","paths":{}}`), limits, origin, 10, approve); err == nil {
		t.Fatal("unsupported version accepted")
	}
}
