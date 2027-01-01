package server

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// wsListReply is decoded with pointers so a reply from a server without the bound (no fields) is told apart from
// one that says "not truncated".
type wsListReply struct {
	Path       string    `json:"path"`
	Entries    []wsEntry `json:"entries"`
	Truncated  *bool     `json:"truncated"`
	TotalSeen  *int      `json:"total_seen"`
	TotalExact *bool     `json:"total_exact"`
	NextAfter  string    `json:"next_after"`
}

func decodeWsList(t *testing.T, w *httptest.ResponseRecorder) wsListReply {
	t.Helper()
	wantCode(t, "list", w, 200)
	var out wsListReply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// fillDir makes n empty regular files named f<i> in dir.
func fillDir(t *testing.T, dir string, n int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range n {
		f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("f%06d", i)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
}

// TestWorkspaceListOfAHugeDirectoryIsBounded: a directory that a task's tools filled with many names is listed with
// at most the default page of entries and says that the listing was cut. Unfixed code returned every entry and had
// no truncation fields. Literal numbers on purpose: this test must keep failing if the bound is removed.
func TestWorkspaceListOfAHugeDirectoryIsBounded(t *testing.T) {
	f := newWsFixture(t)
	const made = 12000
	fillDir(t, filepath.Join(f.ws, "tasks", "t1"), made)
	w := f.get(f.s.wsList, "/api/workspace/list", "tasks/t1")
	out := decodeWsList(t, w)
	if len(out.Entries) > 5000 {
		t.Errorf("listing returned %d entries, want at most 5000", len(out.Entries))
	}
	if out.Truncated == nil || !*out.Truncated {
		t.Errorf("listing of %d names is not marked truncated", made)
	}
	if out.TotalSeen == nil || *out.TotalSeen != made {
		t.Errorf("total_seen = %v, want %d", out.TotalSeen, made)
	}
	if n := w.Body.Len(); n > 5000*400 {
		t.Errorf("response is %d bytes", n)
	}
}

// setWsListLimits lowers the listing bounds for one test.
func setWsListLimits(t *testing.T, page, scan, batch int) {
	t.Helper()
	op, os_, ob := wsListPageMax, wsListScanMax, wsListBatch
	wsListPageMax, wsListScanMax, wsListBatch = page, scan, batch
	t.Cleanup(func() { wsListPageMax, wsListScanMax, wsListBatch = op, os_, ob })
}

func (f *wsFixture) listAfter(t *testing.T, path, after string) wsListReply {
	t.Helper()
	q := "/api/workspace/list?path=" + url.QueryEscape(path)
	if after != "" {
		q += "&after=" + url.QueryEscape(after)
	}
	w := httptest.NewRecorder()
	f.s.wsList(w, adminReq(httptest.NewRequest("GET", q, nil)))
	return decodeWsList(t, w)
}

func wsNames(es []wsEntry) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.Name
	}
	return out
}

// TestWorkspaceListBoundaries is the reintroduction guard: around the page size the reply must hold exactly
// min(n, page) entries and be marked truncated exactly when names were left out. An unbounded ReadDir(-1), a cap
// that is off by one or a missing truncation flag each fail a row.
func TestWorkspaceListBoundaries(t *testing.T) {
	const page = 20
	setWsListLimits(t, page, 1000, 7) // a batch size that does not divide the page: several partial reads
	for _, n := range []int{0, 1, page - 1, page, page + 1, 3 * page} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			f := newWsFixture(t)
			fillDir(t, filepath.Join(f.ws, "tasks", "t"), n)
			out := f.listAfter(t, "tasks/t", "")
			want := min(n, page)
			if len(out.Entries) != want {
				t.Fatalf("%d names: got %d entries, want %d", n, len(out.Entries), want)
			}
			if out.Truncated == nil || *out.Truncated != (n > page) {
				t.Fatalf("%d names: truncated = %v", n, out.Truncated)
			}
			if out.TotalSeen == nil || *out.TotalSeen != n || out.TotalExact == nil || !*out.TotalExact {
				t.Fatalf("%d names: total_seen = %v, total_exact = %v", n, out.TotalSeen, out.TotalExact)
			}
			if (out.NextAfter != "") != (n > page) {
				t.Fatalf("%d names: next_after = %q", n, out.NextAfter)
			}
			for i, e := range out.Entries { // the first page is the first names in order, whatever readdir gave
				if e.Name != fmt.Sprintf("f%06d", i) {
					t.Fatalf("entry %d is %q", i, e.Name)
				}
			}
		})
	}
}

// TestWorkspaceListPagesAreDeterministicAndComplete: mixed directories and files, names differing only in case,
// created in a random order. Walking the pages with next_after yields every name once, in the listing order
// (directories first, then case-insensitive name, then raw name), and two walks agree.
func TestWorkspaceListPagesAreDeterministicAndComplete(t *testing.T) {
	setWsListLimits(t, 7, 1000, 5)
	f := newWsFixture(t)
	base := filepath.Join(f.ws, "tasks", "t")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	type item struct {
		name string
		dir  bool
	}
	var items []item
	for i := range 20 {
		items = append(items, item{fmt.Sprintf("n%02d", i), i%3 == 0})
	}
	items = append(items, item{"Ab", false}, item{"ab", false}, item{"AB", false}, item{"aB", true}, item{"Ab2", true},
		item{"bad\xff\xfename", false})
	rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
	for _, it := range items {
		var err error
		if it.dir {
			err = os.Mkdir(filepath.Join(base, it.name), 0o755)
		} else {
			err = os.WriteFile(filepath.Join(base, it.name), nil, 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	keys := make([]wsListKey, len(items))
	for i, it := range items {
		keys[i] = wsListKeyOf(it.name, it.dir)
	}
	slices.SortFunc(keys, func(a, b wsListKey) int {
		if a.less(b) {
			return -1
		}
		if b.less(a) {
			return 1
		}
		return 0
	})
	var want []string
	for _, k := range keys {
		b, _ := json.Marshal(k.name) // JSON carries an invalid byte as U+FFFD; the cursor keeps the raw name
		var shown string
		json.Unmarshal(b, &shown)
		want = append(want, shown)
	}
	walk := func() []string {
		var got []string
		after := ""
		for range 100 {
			out := f.listAfter(t, "tasks/t", after)
			if *out.TotalSeen != len(items) {
				t.Fatalf("total_seen = %d, want %d", *out.TotalSeen, len(items))
			}
			got = append(got, wsNames(out.Entries)...)
			if out.NextAfter == "" {
				return got
			}
			after = out.NextAfter
		}
		t.Fatal("pagination does not end")
		return nil
	}
	first := walk()
	if !slices.Equal(first, want) {
		t.Fatalf("pages:\n got  %q\n want %q", first, want)
	}
	if second := walk(); !slices.Equal(first, second) {
		t.Fatalf("two walks differ:\n %q\n %q", first, second)
	}
}

// TestWorkspaceListNormalDirectoryUnchanged: a small directory lists as before (directories first, every entry, sizes,
// links as entries), with the new fields saying the listing is whole.
func TestWorkspaceListNormalDirectoryUnchanged(t *testing.T) {
	f := newWsFixture(t)
	out := f.listAfter(t, "", "")
	if got := wsNames(out.Entries); !slices.Equal(got, []string{"real", "dang", "f", "in", "l"}) {
		t.Fatalf("root listing = %q", got)
	}
	if *out.Truncated || !*out.TotalExact || *out.TotalSeen != 5 || out.NextAfter != "" {
		t.Fatalf("whole listing marked as cut: %+v", out)
	}
	out = f.listAfter(t, "real", "")
	if len(out.Entries) != 1 || out.Entries[0].Path != "real/inner.txt" || out.Entries[0].Size != 5 || out.Entries[0].Dir {
		t.Fatalf("real listing = %+v", out.Entries)
	}
}

// TestWorkspaceListScanCeiling: past wsListScanMax names the scan stops; the reply says the count is a lower bound.
func TestWorkspaceListScanCeiling(t *testing.T) {
	setWsListLimits(t, 10, 50, 16)
	f := newWsFixture(t)
	fillDir(t, filepath.Join(f.ws, "tasks", "t"), 51)
	out := f.listAfter(t, "tasks/t", "")
	if len(out.Entries) != 10 || !*out.Truncated || *out.TotalExact || *out.TotalSeen != 50 {
		t.Fatalf("ceiling not reported: %d entries, truncated %v, exact %v, seen %v", len(out.Entries), *out.Truncated, *out.TotalExact, *out.TotalSeen)
	}
	f2 := newWsFixture(t)
	fillDir(t, filepath.Join(f2.ws, "tasks", "t"), 50) // exactly the ceiling is still exact
	out = f2.listAfter(t, "tasks/t", "")
	if !*out.TotalExact || *out.TotalSeen != 50 {
		t.Fatalf("exactly the ceiling: exact %v, seen %v", *out.TotalExact, *out.TotalSeen)
	}
}

// TestWorkspaceListRefusesABadCursor: the cursor is parsed before the directory is opened; junk answers 400.
func TestWorkspaceListRefusesABadCursor(t *testing.T) {
	f := newWsFixture(t)
	for _, c := range []string{"!!", "eA", "", "Zg"} { // not base64, kind "x", (empty = first page), "f" without a name
		q := "/api/workspace/list?path=real&after=" + url.QueryEscape(c)
		w := httptest.NewRecorder()
		f.s.wsList(w, adminReq(httptest.NewRequest("GET", q, nil)))
		want := 400
		if c == "" {
			want = 200
		}
		wantCode(t, "after="+c, w, want)
	}
}

// TestWorkspaceListAnalystRootCountsOnlyVisibleNames: the counts never reveal names an analyst may not see.
func TestWorkspaceListAnalystRootCountsOnlyVisibleNames(t *testing.T) {
	setWsListLimits(t, 2, 1000, 3)
	f := newWsFixture(t)
	for _, d := range []string{"tasks", "sessions", "drafts", "secrets", "private1", "private2"} {
		os.MkdirAll(filepath.Join(f.ws, d), 0o755)
	}
	r := httptest.NewRequest("GET", "/api/workspace/list?path=", nil)
	r = r.WithContext(withPrincipal(r.Context(), &Principal{ID: 2, Username: "a", Role: db.RoleAnalyst}))
	w := httptest.NewRecorder()
	f.s.wsList(w, r)
	out := decodeWsList(t, w)
	if *out.TotalSeen != 3 || !slices.Equal(wsNames(out.Entries), []string{"drafts", "sessions"}) || !*out.Truncated {
		t.Fatalf("analyst root: seen %d, entries %q, truncated %v", *out.TotalSeen, wsNames(out.Entries), *out.Truncated)
	}
}

// TestWorkspaceListResponseSizeIsBounded: with the longest names the file system allows, the reply stays within
// page size times the size of one entry.
func TestWorkspaceListResponseSizeIsBounded(t *testing.T) {
	setWsListLimits(t, 100, 100_000, 64)
	f := newWsFixture(t)
	base := filepath.Join(f.ws, "tasks", "t")
	os.MkdirAll(base, 0o755)
	for i := range 400 {
		name := fmt.Sprintf("%04d", i) + strings.Repeat("x", 251)
		if err := os.WriteFile(filepath.Join(base, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w := f.get(f.s.wsList, "/api/workspace/list", "tasks/t")
	out := decodeWsList(t, w)
	if len(out.Entries) != 100 || *out.TotalSeen != 400 {
		t.Fatalf("got %d entries, seen %d", len(out.Entries), *out.TotalSeen)
	}
	if n := w.Body.Len(); n > 100*700+1024 { // name + path (~520 bytes) and the fixed fields per entry
		t.Fatalf("response is %d bytes", n)
	}
}

// TestWorkspaceListConcurrentWithWriters: listings run while tools add and remove names. Each reply stays within the
// bound and in order. The handler shares no state between requests; -race checks the limit variables are only read.
func TestWorkspaceListConcurrentWithWriters(t *testing.T) {
	setWsListLimits(t, 25, 100_000, 8)
	f := newWsFixture(t)
	base := filepath.Join(f.ws, "tasks", "t")
	fillDir(t, base, 60)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			p := filepath.Join(base, fmt.Sprintf("g%04d", i%200))
			os.WriteFile(p, nil, 0o644)
			os.Remove(filepath.Join(base, fmt.Sprintf("g%04d", (i+100)%200)))
		}
	}()
	var lg sync.WaitGroup
	for range 4 {
		lg.Add(1)
		go func() {
			defer lg.Done()
			for range 20 {
				w := httptest.NewRecorder()
				f.s.wsList(w, adminReq(httptest.NewRequest("GET", "/api/workspace/list?path=tasks/t", nil)))
				if w.Code != 200 {
					t.Errorf("list: %d %s", w.Code, w.Body)
					return
				}
				var out wsListReply
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Error(err)
					return
				}
				if len(out.Entries) > 25 || !*out.Truncated {
					t.Errorf("bound broken under writers: %d entries", len(out.Entries))
				}
				if !slices.IsSortedFunc(out.Entries, func(a, b wsEntry) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) }) {
					t.Errorf("unsorted page")
				}
			}
		}()
	}
	lg.Wait()
	close(stop)
	wg.Wait()
}
