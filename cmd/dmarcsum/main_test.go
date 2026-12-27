package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestBinary builds the real executable and checks exit codes end to end.
func TestBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping build in -short mode")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found in PATH")
	}
	bin := filepath.Join(t.TempDir(), "dmarcsum")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	// No -ldflags here, so that GOFLAGS=-ldflags=... from CI applies.
	build := exec.Command(goBin, "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	reports := filepath.Join("..", "..", "testdata", "reports")

	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"version", []string{"--version"}, 0, "dmarcsum "},
		{"table", []string{reports}, 0, "Top failing sources"},
		{"threshold", []string{"--fail-on", "5%", reports}, 1, "Messages:"},
		{"usage", []string{"--format", "yaml", reports}, 2, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(bin, tt.args...)
			cmd.Stdin = strings.NewReader("")
			out, err := cmd.Output()
			code := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tt.wantCode {
				t.Errorf("exit %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(string(out), tt.wantOut) {
				t.Errorf("output lacks %q:\n%s", tt.wantOut, out)
			}
		})
	}
	_ = os.Remove(bin)
}
