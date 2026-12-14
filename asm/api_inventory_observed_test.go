package asm

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAPIObservedJSONShape(t *testing.T) {
	allow := func(_ []APIPathSegment, name string) bool {
		return name == "items" || name == "id" || name == "*" || name == "0"
	}
	raw := []byte(`{"items":[{"id":42,"*":"SECRET_SENTINEL","0":null},{"id":"PRIVATE_VALUE"},{"id":false}],"PRIVATE_FIELD":{"id":"SECRET_SENTINEL"}}`)
	got, err := ExtractAPIObservedJSONShape(context.Background(), raw, allow)
	if err != nil || !got.Partial || !got.Redacted {
		t.Fatalf("shape metadata: %v", err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET_SENTINEL", "PRIVATE_FIELD", "PRIVATE_VALUE", "42"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatal("raw input leaked")
		}
	}
	found := false
	for _, f := range got.Fields {
		if len(f.Path) == 3 && f.Path[0].Name == "items" && f.Path[1].Kind == "array_item" && f.Path[2].Name == "id" {
			found = strings.Join(f.Types, ",") == "boolean,number,string"
		}
	}
	if !found {
		t.Fatal("observed type union missing")
	}
	repeat, err := ExtractAPIObservedJSONShape(context.Background(), raw, allow)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := json.Marshal(repeat)
	if string(encoded) != string(again) {
		t.Fatal("non-deterministic shape")
	}
}

func TestAPIObservedJSONShapeRejectsInvalid(t *testing.T) {
	allow := func(_ []APIPathSegment, _ string) bool { return true }
	for _, input := range []string{
		`{"PRIVATE_FIELD":1,"PRIVATE_FIELD":2}`, `{"PRIVATE_FIELD":`, `{} {}`,
		strings.Repeat("[", apiShapeMaxDepth+1) + "0" + strings.Repeat("]", apiShapeMaxDepth+1),
		strings.Repeat(" ", apiShapeMaxBytes+1),
		"[" + strings.Repeat("0,", apiShapeMaxNodes) + "0]",
	} {
		got, err := ExtractAPIObservedJSONShape(context.Background(), []byte(input), allow)
		if err == nil || len(got.Fields) != 0 || strings.Contains(err.Error(), "PRIVATE_FIELD") {
			t.Fatal("invalid observation accepted or echoed")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ExtractAPIObservedJSONShape(ctx, []byte(`{}`), allow); err == nil {
		t.Fatal("cancelled observation accepted")
	}
	if _, err := ExtractAPIObservedJSONShape(context.Background(), []byte(`{}`), nil); err == nil {
		t.Fatal("missing field policy accepted")
	}
}
