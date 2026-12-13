package asm

import (
	"errors"
	"sort"
	"strings"
)

// OfflineAPIOperation is a declared fact, never evidence of reachability.
type OfflineAPIOperation struct {
	ID     string
	Method string
	Path   string
}

// OfflineAPIOperations is intentionally partial until parameter, schema and
// reference normalization are implemented. It contains no raw document data.
type OfflineAPIOperations struct {
	Origin     APIOrigin
	Operations []OfflineAPIOperation
	Partial    bool
}

// NormalizeOfflineAPIOperations requires an explicit trusted origin and a
// caller-owned path approval policy. It never uses servers URLs from the
// document, and does not resolve references or perform network operations.
// The approval callback must reject paths containing sensitive metadata.
func NormalizeOfflineAPIOperations(data []byte, limits OfflineAPIJSONLimits, origin APIOriginIdentity, maxOperations int, approvePath func(string) bool) (OfflineAPIOperations, error) {
	if maxOperations <= 0 || maxOperations > 10000 || approvePath == nil {
		return OfflineAPIOperations{}, errors.New("invalid offline API operation policy")
	}
	o, err := NewAPIOrigin(origin)
	if err != nil {
		return OfflineAPIOperations{}, err
	}
	doc, err := decodeOfflineAPIJSON(data, limits)
	if err != nil {
		return OfflineAPIOperations{}, err
	}
	version, ok := doc["openapi"].(string)
	if !ok || !offlineAPISupportedVersion(version) {
		return OfflineAPIOperations{}, errors.New("unsupported OpenAPI version")
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return OfflineAPIOperations{}, errors.New("missing or invalid OpenAPI paths")
	}
	result := OfflineAPIOperations{Origin: o, Operations: []OfflineAPIOperation{}, Partial: true}
	keys := make([]string, 0, len(paths))
	for path := range paths {
		keys = append(keys, path)
	}
	sort.Strings(keys)
	methods := []string{"delete", "get", "head", "options", "patch", "post", "put", "trace"}
	for _, path := range keys {
		if !apiSafePath(path) || !approvePath(path) {
			continue
		}
		item, ok := paths[path].(map[string]any)
		if !ok {
			continue
		}
		if _, ref := item["$ref"]; ref {
			continue
		}
		// Overrides need explicit origin mapping; never silently attribute
		// operations with a different server context to the approved origin.
		if _, override := item["servers"]; override {
			continue
		}
		for _, method := range methods {
			op, ok := item[method].(map[string]any)
			if !ok {
				continue
			}
			if _, override := op["servers"]; override {
				continue
			}
			if _, ref := op["$ref"]; ref {
				continue
			}
			if len(result.Operations) == maxOperations {
				return result, nil
			}
			verb := strings.ToUpper(method)
			id, err := APIOperationKey(APIOperationIdentity{
				ScheduleID: o.ScheduleID, ServiceID: o.ID, Method: verb,
				Kind: APIDeclaredTemplate, SafePath: path,
			})
			if err != nil {
				return OfflineAPIOperations{}, err
			}
			result.Operations = append(result.Operations, OfflineAPIOperation{ID: id, Method: verb, Path: path})
		}
	}
	return result, nil
}

func offlineAPISupportedVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 || parts[0] != "3" || (parts[1] != "0" && parts[1] != "1") || len(parts[2]) == 0 || len(parts[2]) > 6 {
		return false
	}
	for _, c := range parts[2] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
