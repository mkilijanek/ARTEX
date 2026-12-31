package traffic

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// GHSA-j734-qc49-62qv (H-02, #842). An exchange id is the unix second plus a
// per-process counter modulo 10000, so the same id can be issued twice: a
// restart inside one second, a clock stepping back, or more than 10000
// exchanges in one second. A repeated id must never replace the stored
// exchange (that strands the old full-text row at a rowid no deletion can
// reach, and loses an exchange a finding may already reference), and no
// full-text row may outlive its exchange.

// ftsRowsMatching counts full-text rows whose indexed text contains text.
func ftsRowsMatching(t *testing.T, tr *Traffic, text string) int {
	t.Helper()
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote(text)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// orphanFTSRows counts full-text rows that belong to no exchange.
func orphanFTSRows(t *testing.T, tr *Traffic) int {
	t.Helper()
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts WHERE rowid NOT IN (SELECT rowid FROM exchanges)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// repeatID records two exchanges with the counter stepped back between them,
// so both are issued the same counter value inside one second: the id the old
// code repeated. It retries when the pair straddles a second boundary.
func repeatID(t *testing.T, tr *Traffic, first, second func()) {
	t.Helper()
	for attempt := 0; attempt < 5; attempt++ {
		start := time.Now().Unix()
		first()
		tr.seq.Add(-1) // the counter comes round to the same value
		second()
		if time.Now().Unix() == start {
			return
		}
		if _, _, err := tr.DeleteAll(); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("could not record two exchanges inside one second")
}

func TestRepeatedExchangeIDKeepsBothExchangesAndNoOrphanIndexRow(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record func(tr *Traffic, host, body string)
	}{
		{"proxy", func(tr *Traffic, host, body string) {
			tr.record(newFlow(host, "POST", "/login", nil, []byte(body)))
		}},
		{"external", func(tr *Traffic, host, body string) {
			if err := tr.RecordExternal(ExternalExchange{Method: "POST", URL: "https://" + host + "/login", Status: 200,
				ResponseHeaders: map[string]string{"content-type": "text/plain"}, ResponseBody: body}); err != nil {
				t.Fatal(err)
			}
		}},
		{"proxy-then-external", func(tr *Traffic, host, body string) {
			if host == "old.example" {
				tr.record(newFlow(host, "POST", "/login", nil, []byte(body)))
				return
			}
			if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://" + host + "/home", Status: 200,
				ResponseHeaders: map[string]string{"content-type": "text/plain"}, ResponseBody: body}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			if !tr.fts {
				t.Skip("driver does not have FTS5 enabled")
			}
			const oldText = "old-placeholder-marker"
			repeatID(t, tr,
				func() { tc.record(tr, "old.example", oldText) },
				func() { tc.record(tr, "new.example", "replacement body") })

			n, err := tr.Count()
			if err != nil {
				t.Fatal(err)
			}
			if n != 2 {
				t.Fatalf("after a repeated counter value the store holds %d exchange(s); want 2 (the first was replaced)", n)
			}
			if got := orphanFTSRows(t, tr); got != 0 {
				t.Errorf("full-text index holds %d row(s) of no exchange; want 0", got)
			}
			if got := ftsRowsMatching(t, tr, oldText); got != 1 {
				t.Errorf("full-text rows for the first exchange's text = %d; want 1", got)
			}
			if _, err := tr.DeleteHost("old.example"); err != nil {
				t.Fatal(err)
			}
			if got := ftsRowsMatching(t, tr, oldText); got != 0 {
				t.Errorf("after deleting its host, ex_fts still holds %d row(s) for %q; want 0", got, oldText)
			}
			rows, err := tr.query("new.example", "", oldText, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 0 {
				t.Errorf("body search for deleted text returned %d unrelated exchange(s); want none", len(rows))
			}
			if _, _, err := tr.DeleteAll(); err != nil {
				t.Fatal(err)
			}
			if got := orphanFTSRows(t, tr); got != 0 {
				t.Errorf("after DeleteAll the full-text index holds %d row(s); want 0", got)
			}
		})
	}
}

// TestIDsStayUniqueWhenTheCounterWraps covers the >10000-per-second class: the
// counter is moved so every value of one second's 4-digit window is used.
func TestIDsStayUniqueWhenTheCounterWraps(t *testing.T) {
	tr, _ := openTraffic(t)
	for attempt := 0; attempt < 5; attempt++ {
		start := time.Now().Unix()
		for i := 0; i < 3; i++ {
			tr.record(newFlow("wrap.example", "GET", fmt.Sprintf("/a%d", i), nil, []byte("x")))
			tr.seq.Add(9999) // the next value is n+10000: the same 4-digit suffix
		}
		if time.Now().Unix() == start {
			break
		}
		if _, _, err := tr.DeleteAll(); err != nil {
			t.Fatal(err)
		}
	}
	n, err := tr.Count()
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("store holds %d exchange(s) after a counter wrap; want 3", n)
	}
	if tr.fts {
		if got := orphanFTSRows(t, tr); got != 0 {
			t.Fatalf("full-text index holds %d orphan row(s); want 0", got)
		}
	}
}

// TestOpenSweepsOrphanIndexRows: a store written by the old code already holds
// orphan rows no deletion reaches; the next Open removes them, and DeleteAll
// leaves no full-text row at all.
func TestOpenSweepsOrphanIndexRows(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.fts {
		tr.Close()
		t.Skip("driver does not have FTS5 enabled")
	}
	tr.record(newFlow("kept.example", "GET", "/", nil, []byte("kept-placeholder-text")))
	// The state the old REPLACE left behind: a full-text row at a rowid no
	// exchange has.
	if _, err := tr.db.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, 900001, "stranded-placeholder-text"); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr, err = Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if got := ftsRowsMatching(t, tr, "stranded-placeholder-text"); got != 0 {
		t.Errorf("after reopening, the orphan full-text row is still there (%d); want 0", got)
	}
	if got := ftsRowsMatching(t, tr, "kept-placeholder-text"); got != 1 {
		t.Errorf("the sweep removed a live exchange's full-text row (%d left); want 1", got)
	}
	if _, err := tr.db.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, 900002, "stranded-again"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("after DeleteAll the full-text index holds %d row(s); want 0", left)
	}
}

// TestConcurrentRecordersNeverShareAnID runs both capture paths at once with the
// counter pushed back between writes, under -race.
func TestConcurrentRecordersNeverShareAnID(t *testing.T) {
	tr, _ := openTraffic(t)
	const per = 10
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				body := fmt.Sprintf("worker-%d-item-%d", w, i)
				if w%2 == 0 {
					tr.record(newFlow("c.example", "GET", "/"+body, nil, []byte(body)))
				} else if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://c.example/" + body, Status: 200, ResponseBody: body}); err != nil {
					t.Error(err)
				}
				tr.seq.Add(-1)
			}
		}(w)
	}
	wg.Wait()
	n, err := tr.Count()
	if err != nil {
		t.Fatal(err)
	}
	if n != 4*per {
		t.Fatalf("store holds %d exchanges; want %d", n, 4*per)
	}
	if tr.fts {
		if got := orphanFTSRows(t, tr); got != 0 {
			t.Fatalf("full-text index holds %d orphan row(s); want 0", got)
		}
	}
}
