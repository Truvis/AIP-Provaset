package probe

import (
	"context"
	"net/http"
	"testing"
	"time"

	"provaset/internal/model"
)

// The signatures docs/API.md section 9 promises. internal/apicheck pins the
// same ones. This copy lets the package prove them on its own.
var (
	_ func(context.Context, string, *model.Detection, Options) ([]model.Finding, error) = Run
	_ func(*model.Detection) []model.Issue                                              = Lint
	_ Issue                                                                             = model.Issue{}
	_                                                                                   = Options{
		Compare:    model.CompareFunc(nil),
		HTTPClient: (*http.Client)(nil),
		Timeout:    time.Duration(0),
		UserAgent:  "",
	}
)

func TestDocumentedLimits(t *testing.T) {
	if MaxProbesPerDetection != 3 || MaxPathLen != 200 || MaxQueryLen != 100 {
		t.Errorf("limits = %d, %d, %d; SPEC section 6 says 3, 200, 100", MaxProbesPerDetection, MaxPathLen, MaxQueryLen)
	}
	if MaxRedirects != 3 {
		t.Errorf("MaxRedirects = %d, want 3", MaxRedirects)
	}
	if DefaultTimeout != 10*time.Second {
		t.Errorf("DefaultTimeout = %v, docs/API.md says 10 s", DefaultTimeout)
	}
}
