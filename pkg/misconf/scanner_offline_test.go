package misconf

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/iac/detection"
	"github.com/aquasecurity/trivy/pkg/mapfs"
)

func TestScanner_TerraformRemoteModules(t *testing.T) {
	tests := []struct {
		name    string
		offline bool
	}{
		{name: "offline scan never downloads", offline: true},
		{name: "online scan downloads", offline: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requested atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requested.Store(true)
				w.WriteHeader(http.StatusNotFound)
			}))
			defer server.Close()

			fsys := mapfs.New()
			require.NoError(t, fsys.WriteVirtualFile("main.tf", []byte(`module "remote" {
  source = "git::`+server.URL+`/module.git"
}
`), 0o666))

			s, err := NewScanner(detection.FileTypeTerraform, ScannerOption{Offline: tt.offline})
			require.NoError(t, err)

			_, err = s.Scan(t.Context(), fsys)
			require.NoError(t, err)
			assert.Equal(t, !tt.offline, requested.Load())
		})
	}
}
