package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Real-backend fixture of declared responses (#324, option 3) for web/e2e-real/asm-324-responses.spec.ts: schedule f of
// TestASMRealBackendBrowserFixture, created through the API, holds one document imported through the real offline
// import (asmImportOfflineOpenAPI: normalizer, description policy, migration 5024 storage) at one origin:
//
//	GET    /widgets/{widgetId}  404 description-only (retained), 5XX (retained), 418 with markup (withheld: markup),
//	                            429 with a URL (withheld: redacted)
//	DELETE /widgets/{widgetId}  204 bodyless (retained)
//
// Nothing in the document declares content, so the per-origin openapi.json must carry no content for any of them.

const rbeRespDoc = `{"openapi":"3.1.0","info":{"title":"rbe-f","version":"1"},
"paths":{"/widgets/{widgetId}":{"parameters":[{"name":"widgetId","in":"path","required":true,"schema":{"type":"string"}}],
 "get":{"responses":{
  "404":{"description":"No such widget."},
  "5XX":{"description":"Server error."},
  "418":{"description":"<img src=x onerror=alert(1)>"},
  "429":{"description":"See https://internal.example/limits"}}},
 "delete":{"responses":{"204":{"description":"Deleted."}}}}}}`

type rbeResponseFixture struct {
	Schedule int64  `json:"schedule"`
	Name     string `json:"name"`
	Origin   string `json:"origin"`
	URL      string `json:"url"`
	Revision string `json:"revision"`
	// Retained maps "<METHOD> <status>" to the declared description the export must carry; Withheld maps
	// "<METHOD> <status>" to the omission reason; Markup and URL are the withheld texts, which must appear nowhere.
	Retained map[string]string `json:"retained"`
	Withheld map[string]string `json:"withheld"`
	Markup   string            `json:"markup"`
	URLText  string            `json:"url_text"`
}

func rbeSeedResponses(t *testing.T, ctx context.Context, s *Server,
	request func(string, string, string) *httptest.ResponseRecorder) *rbeResponseFixture {
	t.Helper()
	fx := &rbeResponseFixture{Name: "rbe-f declared responses",
		Retained: map[string]string{"GET 404": "No such widget.", "GET 5XX": "Server error.", "DELETE 204": "Deleted."},
		Withheld: map[string]string{"GET 418": "response_description_markup", "GET 429": "response_description_redacted"},
		Markup:   "<img src=x onerror=alert(1)>", URLText: "https://internal.example/limits"}
	body, _ := json.Marshal(map[string]any{"name": fx.Name, "cron": "0 4 * * *", "timezone": "UTC", "window_start": "01:00",
		"window_end": "05:00", "scope": map[string]any{"seed_domains": []string{"rbe-f.example"}},
		"limits": map[string]any{"user_agent": "ASM-agent/1.0 (+mailto:soc@rbe-f.example)"}})
	w := request(http.MethodPost, "/api/asm/schedules", string(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("create the declared-responses schedule = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	fx.Schedule = sched.ID
	host := "api.rbe-f.example"
	mapping := asm.APIOriginIdentity{ScheduleID: sched.ID, Scheme: "https", Host: host, BasePath: "/"}
	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	fx.Origin, fx.URL = org.ID, "https://"+host
	if fx.Revision, err = s.asmImportOfflineOpenAPI(ctx, sched.ID, []byte(rbeRespDoc), mapping); err != nil {
		t.Fatalf("offline import: %v", err)
	}
	return fx
}
