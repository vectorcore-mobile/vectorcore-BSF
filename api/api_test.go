package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"vectorcore-bsf/internal/mgmt"
)

// The handlers answer before anything runs behind them.
func TestEmpty(t *testing.T) {
	h, _ := mgmt.New(mgmt.Options{Title: "t", Version: "v", Metrics: BSF{}.Metrics, Register: BSF{}.Register})
	for path, want := range map[string]int{"/api/v1/health": 200, "/api/v1/status": 200, "/api/v1/logs": 200, "/metrics": 200, "/api/v1/settings": 503, "/": 404} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}
