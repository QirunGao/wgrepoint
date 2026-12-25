package tests

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wgrepoint/app"
)

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = app.RunCLI(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunVersion(t *testing.T) {
	code, stdout, stderr := runCLI("--version")
	if code != 0 || strings.TrimSpace(stdout) != app.Version || stderr != "" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestRunRejectsUnexpectedArgument(t *testing.T) {
	code, _, stderr := runCLI("extra")
	if code != 2 || !strings.Contains(stderr, "unexpected argument") || !strings.Contains(stderr, "usage:") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
}

func TestRunRejectsMissingConfig(t *testing.T) {
	code, _, stderr := runCLI("-c", filepath.Join(t.TempDir(), "missing.toml"))
	if code != 1 || !strings.Contains(stderr, "decode config") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
}
