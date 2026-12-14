package version

import "runtime"

// Build metadata populated via -ldflags at build time.
var (
	Version   = "1.0.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Info describes build and runtime metadata exposed by health/version endpoints.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
}

// Current returns the active build metadata.
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
	}
}
