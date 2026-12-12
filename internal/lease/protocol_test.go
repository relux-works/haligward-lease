package lease

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTagAndResourceIDByteLimit(t *testing.T) {
	server := newTestServer(t)
	uid := uint32(server.ownerUID)
	for _, tc := range []struct {
		name    string
		size    int
		tagCode string
		idCode  string
	}{
		{name: "at limit", size: 128, tagCode: "unknown_tag"},
		{name: "over limit", size: 129, tagCode: "invalid_tag", idCode: "invalid_resource_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := strings.Repeat("a", tc.size)
			resp := request(t, server, uid, map[string]any{
				"version": 1, "type": "request", "op": "lease.acquire", "request_id": id[:tc.size-1],
				"data": map[string]any{"requester_id": "test-caller", "tag": id, "duration_ns": int64(1_000_000_000), "wait_mode": "no_wait"},
			})
			if resp.Code != tc.tagCode {
				t.Fatalf("%d-byte tag response = %q, want %q", tc.size, resp.Code, tc.tagCode)
			}
			resourceID, code := parseResourceID(json.RawMessage(`"` + id + `"`))
			if code != tc.idCode || (code == "" && resourceID != id) {
				t.Fatalf("%d-byte resource ID response = (%q, %q), want code %q", tc.size, resourceID, code, tc.idCode)
			}
		})
	}
}

// TestRequestEnvelopeAllowsItsDeclaredKeyAndRejectsUnknownKeys proves acquire request IDs remain accepted while unknown envelope keys are refused without reserving their IDs.
func TestRequestEnvelopeAllowsItsDeclaredKeyAndRejectsUnknownKeys(t *testing.T) {
	server := newTestServer(t)
	uid := uint32(server.ownerUID)

	valid := request(t, server, uid, map[string]any{
		"version": 1, "type": "request", "op": "lease.acquire", "request_id": "valid-request",
		"data": map[string]any{"requester_id": "test-caller", "tag": "missing.pool", "duration_ns": int64(1_000_000_000), "wait_mode": "no_wait"},
	})
	if valid.Code != "unknown_tag" {
		t.Fatalf("declared request_id acquire = %#v, want unknown_tag after envelope acceptance", valid)
	}

	invalid := request(t, server, uid, map[string]any{
		"version": 1, "type": "request", "op": "lease.acquire", "request_id": "extra-key-request", "unexpected": true,
		"data": map[string]any{"tag": "missing.pool", "duration_ns": int64(1_000_000_000), "wait_mode": "no_wait"},
	})
	if invalid.Code != "invalid_request" {
		t.Fatalf("unknown envelope key = %#v, want invalid_request", invalid)
	}

	status := request(t, server, uid, map[string]any{
		"version": 1, "type": "request", "op": "lease.status",
		"data": map[string]any{"request_id": "extra-key-request"},
	})
	if status.Code != "unknown_request" {
		t.Fatalf("status after envelope refusal = %#v, want no reserved request", status)
	}
}
