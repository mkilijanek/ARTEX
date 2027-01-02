package server

import (
	"strings"
	"testing"
)

// GHSA-8rf2-rphq-f7j4 (#842): the extension ingest stored every exchange it
// was sent, for any host, with capture off, and ARTEX's own requests too. This
// file uses only the HTTP API, so it is the pre-fix regression.

const ingestOneExchange = `{"task_id":999999,"exchanges":[
	{"method":"GET","url":"https://unrelated.example/login","status":200,
	 "requestHeaders":{"authorization":"Bearer placeholder-third-party"},"responseBody":"ok"}]}`

func TestTrafficIngestRefusedWhileCaptureIsOff(t *testing.T) {
	s, request := ingestServer(t)
	s.m.trafficOn = false
	w := request("POST", "/api/traffic/ingest", ingestOneExchange)
	if n, _ := s.m.Traffic().Count(); n != 0 {
		t.Fatalf("with traffic capture off the ingest stored %d exchange(s) (status %d %s); want 0", n, w.Code, w.Body)
	}
}

func TestTrafficIngestStoresNothingOutsideTheTaskScope(t *testing.T) {
	s, request := ingestServer(t)
	s.m.trafficOn = true
	// Task 999999 does not exist, so it has no scope: nothing is in it.
	w := request("POST", "/api/traffic/ingest", ingestOneExchange)
	if n, _ := s.m.Traffic().Count(); n != 0 {
		t.Fatalf("an exchange outside every task scope was stored (%d; status %d %s); want 0", n, w.Code, w.Body)
	}
	// ARTEX's own API requests are never evidence.
	own := strings.Replace(ingestOneExchange, "https://unrelated.example/login", "http://example.com/api/tasks", 1)
	w = request("POST", "/api/traffic/ingest", own)
	if n, _ := s.m.Traffic().Count(); n != 0 {
		t.Fatalf("ARTEX's own request was stored (%d; status %d %s); want 0", n, w.Code, w.Body)
	}
}
