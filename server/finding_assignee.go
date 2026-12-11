package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/mkilijanek/artex/db"
)

// Finding assignee (issue #78, docs/design-analyst-accounts.md section 5). Operator metadata: it is returned by the HTTP
// finding views and exports only, never by an agent tool, a chat mention, a retest snapshot or a notification.

// FindingAssigneeDTO is the assignee of a finding as the web sees it: the immutable account id and the display name.
type FindingAssigneeDTO struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func assigneeDTO(id *int64, name string) *FindingAssigneeDTO {
	if id == nil {
		return nil
	}
	return &FindingAssigneeDTO{ID: i64s(*id), Name: name}
}

// optionalAssignee is the tri-state body field assignee_id: absent (leave the assignment alone), null (clear it) or an
// account id. A plain *int64 cannot tell the first two apart, because encoding/json leaves a pointer nil for both.
// The value is a number or a string of digits; anything else (a float, a negative or zero id, a bool, an object, a
// string that is not all digits) sets Bad and is answered with a fixed 400 message.
type optionalAssignee struct {
	Set  bool
	Null bool
	ID   int64
	Bad  bool
}

// UnmarshalJSON is called for a present key only, and for null as well (unlike a pointer field).
func (a *optionalAssignee) UnmarshalJSON(b []byte) error {
	a.Set = true
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		a.Null = true
		return nil
	}
	if len(b) >= 2 && b[0] == '"' {
		var s string
		if json.Unmarshal(b, &s) != nil {
			a.Bad = true
			return nil
		}
		b = []byte(s)
	}
	if len(b) == 0 || len(b) > 18 {
		a.Bad = true
		return nil
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			a.Bad = true
			return nil
		}
	}
	id, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || id <= 0 {
		a.Bad = true
		return nil
	}
	a.ID = id
	return nil
}

// applyAssigneePatch performs the assignee part of PATCH /api/exploration/findings/{id}: validation, authorization and
// the write. It runs before any other field is written, so a refused assignee leaves the finding untouched. A reply has
// been written when it returns false. The actor is the authenticated principal, never anything from the request body.
func (s *Server) applyAssigneePatch(w http.ResponseWriter, r *http.Request, findingID int64, a optionalAssignee) bool {
	p := principalOf(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	if a.Bad {
		writeErr(w, 400, "invalid assignee_id: expected an account id or null")
		return false
	}
	// A finding that the task view shows as inherited is read-only there, like the other fields.
	if r.URL.Query().Get("context_task") != "" {
		if _, ok := s.findingTrafficAccess(w, r, true); !ok {
			return false
		}
	}
	var to *int64
	if !a.Null {
		to = &a.ID
	}
	changed, err := s.m.pg.AssignFinding(r.Context(), findingID, p.ID, to)
	switch {
	case errors.Is(err, db.ErrAssigneeInactive):
		writeErr(w, 400, "assignee_id: unknown or inactive account")
		return false
	case errors.Is(err, db.ErrFindingNotFound):
		writeErr(w, 404, "finding not found")
		return false
	case err != nil:
		log.Printf("[findings] assignee finding=%d by id=%d: %v", findingID, p.ID, err)
		writeErr(w, 500, "Could not change the assignee")
		return false
	}
	if changed {
		if to == nil {
			log.Printf("[findings] assignee cleared finding=%d by id=%d", findingID, p.ID)
		} else {
			log.Printf("[findings] assignee set finding=%d to id=%d by id=%d", findingID, *to, p.ID)
		}
	}
	return true
}

type assigneeOptionDTO struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IsMe bool   `json:"is_me"`
}

// GET /api/options/users — the assignee picker: the active accounts, by display name. No user name, role or state, and
// no disabled or deleted account. is_me marks the caller's own account ("Assign to me" sets exactly that id).
func (s *Server) optionsUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p := principalOf(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	list, err := pg.ListAssigneeOptions(r.Context())
	if err != nil {
		writeErr(w, 500, "Could not read the accounts")
		return
	}
	out := make([]assigneeOptionDTO, 0, len(list))
	for _, o := range list {
		out = append(out, assigneeOptionDTO{ID: i64s(o.ID), Name: o.Name, IsMe: o.ID == p.ID})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"users": out})
}

// findingFilterFromRequest is findingFilterFromQuery plus the one field that needs the caller: assignee=me is the
// authenticated account (resolved here from the principal), assignee=<id> a given account. Any other value is a filter
// that matches nothing, never "no filter", so a typo cannot widen a "my findings" view.
func findingFilterFromRequest(r *http.Request) db.FindingFilter {
	q := r.URL.Query()
	f := findingFilterFromQuery(q)
	switch v := normFilter(q.Get("assignee")); {
	case v == "":
	case v == "me":
		f.Assignee = -1
		if p := principalOf(r); p != nil {
			f.Assignee = p.ID
		}
	default:
		f.Assignee = -1
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			f.Assignee = id
		}
	}
	return f
}
