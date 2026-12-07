package artifact

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/extension"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/vex"
)

type nameOnlyHook struct{}

func (nameOnlyHook) Name() string { return "test-hook" }

func Test_skipDependencyGraph(t *testing.T) {
	tests := []struct {
		name     string
		format   types.Format
		listAll  bool
		vex      bool
		hook     bool
		disabled []analyzer.Type
		want     bool
	}{
		{name: "json", format: types.FormatJSON, want: true},
		{name: "json with --list-all-pkgs", format: types.FormatJSON, listAll: true},
		{name: "table", format: types.FormatTable},
		{name: "cyclonedx", format: types.FormatCycloneDX},
		{name: "json with --vex", format: types.FormatJSON, vex: true},
		{name: "json with a hook", format: types.FormatJSON, hook: true},
		{name: "json without lockfile analyzers", format: types.FormatJSON, disabled: analyzer.TypeLockfiles},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.hook {
				extension.RegisterHook(nameOnlyHook{})
				t.Cleanup(func() { extension.DeregisterHook(nameOnlyHook{}.Name()) })
			}
			opts := flag.Options{
				ReportOptions: flag.ReportOptions{Format: tt.format, ListAllPkgs: tt.listAll},
			}
			if tt.vex {
				opts.VEXSources = []vex.Source{{Type: vex.TypeRepository}}
			}
			assert.Equal(t, tt.want, skipDependencyGraph(opts, tt.disabled))
		})
	}
}
