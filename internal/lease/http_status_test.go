package lease

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSPEC001ServiceUnavailableHTTPStatuses(t *testing.T) {
	for _, code := range []string{
		"daemon_unavailable", "clock_unavailable", "result_unknown", "storage_unavailable",
		"state_corrupt", "state_incompatible", "permissions_invalid", "unsafe_state_path",
		"socket_path_too_long", "instance_running", "socket_stale_uncertain",
	} {
		t.Run(code, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeHTTPResponse(rec, Response{Code: code})
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("HTTP status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
			}
		})
	}
}
