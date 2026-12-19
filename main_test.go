package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/osama-fth/PortScanner/internal/scanner"
)

type cliFakeConn struct {
	net.Conn
	banner []byte
	read   bool
}

func (c *cliFakeConn) Read(b []byte) (int, error) {
	if c.read || len(c.banner) == 0 {
		return 0, context.DeadlineExceeded
	}
	c.read = true
	return copy(b, c.banner), nil
}

func (c *cliFakeConn) Close() error                    { return nil }
func (c *cliFakeConn) SetReadDeadline(time.Time) error { return nil }

func fakeScanner() *scanner.Scanner {
	return &scanner.Scanner{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(address)
			switch port {
			case "22":
				return &cliFakeConn{banner: []byte("SSH-2.0-OpenSSH_9.0\r\n")}, nil
			case "80":
				return nil, syscall.ECONNREFUSED
			case "443":
				return nil, context.DeadlineExceeded
			case "9000":
				return nil, syscall.EMFILE
			default:
				return nil, syscall.ECONNREFUSED
			}
		},
	}
}

func TestCLI_RejectsInvalidFlagsAndConflicts(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"extra positional arg", []string{"192.168.1.1"}},
		{"ports conflicts with start", []string{"-ports", "80,443", "-start", "1"}},
		{"ports conflicts with end", []string{"-ports", "80,443", "-end", "100"}},
		{"invalid format", []string{"-ports", "80", "-format", "xml"}},
		{"negative retries", []string{"-ports", "80", "-retries", "-1"}},
		{"zero timeout", []string{"-ports", "80", "-timeout", "0"}},
		{"invalid ports spec", []string{"-ports", "99999"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, fakeScanner(), &stdout, &stderr)
			if code != 2 {
				t.Fatalf("args=%v: exit code = %d, want 2 (stderr: %s)", tc.args, code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("args=%v: expected empty stdout on CLI error, got %q", tc.args, stdout.String())
			}
		})
	}
}

func TestCLI_JSONOutputIsPureAndStructured(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{
		"-host", "127.0.0.1",
		"-ports", "22,80,443,9000",
		"-banner",
		"-format", "json",
		"-show-filtered",
		"-verbose",
	}

	code := run(context.Background(), args, fakeScanner(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
	}

	var decoded struct {
		Target      string               `json:"target"`
		ResolvedIP  string               `json:"resolved_ip"`
		Interrupted bool                 `json:"interrupted"`
		Summary     scanner.Summary      `json:"summary"`
		Results     []scanner.PortResult `json:"results"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\nraw stdout:\n%s", err, stdout.String())
	}

	if decoded.Target != "127.0.0.1" || decoded.ResolvedIP != "127.0.0.1" {
		t.Fatalf("unexpected target/ip: %+v", decoded)
	}
	if decoded.Summary.Open != 1 || decoded.Summary.Closed != 1 || decoded.Summary.Filtered != 1 || decoded.Summary.Errors != 1 {
		t.Fatalf("unexpected summary: %+v", decoded.Summary)
	}
	if !decoded.Summary.ResourceLimitHit {
		t.Fatalf("expected resource_limit_hit=true")
	}
	// open (22), filtered (443, because -show-filtered), error (9000) -> 3 entries (closed 80 omitted)
	if len(decoded.Results) != 3 {
		t.Fatalf("expected 3 results in JSON, got %d: %+v", len(decoded.Results), decoded.Results)
	}
	if decoded.Results[0].Port != 22 || decoded.Results[0].Banner != "SSH-2.0-OpenSSH_9.0" {
		t.Fatalf("unexpected port 22 result: %+v", decoded.Results[0])
	}
	if !strings.Contains(stderr.String(), "ulimit") {
		t.Fatalf("expected ulimit warning on stderr when ResourceLimitHit is true, got: %s", stderr.String())
	}
}

func TestCLI_TextOutputSeparatesProgressFromStdout(t *testing.T) {
	var stdout, stderr bytes.Buffer
	args := []string{
		"-host", "127.0.0.1",
		"-ports", "22,80",
		"-banner",
		"-progress",
	}

	code := run(context.Background(), args, fakeScanner(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
	}

	out := stdout.String()
	if strings.Contains(out, "[Progress]") {
		t.Fatalf("progress bar leaked into stdout: %q", out)
	}
	if !strings.Contains(out, "Porta 22") || !strings.Contains(out, "SSH-2.0-OpenSSH_9.0") {
		t.Fatalf("expected open port and banner in stdout, got:\n%s", out)
	}
	if !strings.Contains(stderr.String(), "[Progress]") {
		t.Fatalf("expected progress output on stderr, got:\n%s", stderr.String())
	}
}

func TestCLI_HelpExitsZero(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-h"}, fakeScanner(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("help exit code = %d, want 0", code)
	}
}

func TestCLI_StartEndBackwardsCompatibility(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-host", "127.0.0.1", "-start", "22", "-end", "23", "-progress=false"}, fakeScanner(), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Porta 22 aperta") {
		t.Fatalf("expected port 22 open in output, got:\n%s", stdout.String())
	}
}

func TestCLI_InterruptedReturns130WithPartialJSON(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := &scanner.Scanner{
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(address)
			if port == "22" {
				return &cliFakeConn{}, nil
			}
			cancel()
			<-dctx.Done()
			return nil, dctx.Err()
		},
	}

	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{"-host", "127.0.0.1", "-ports", "22,80,443", "-workers", "1", "-format", "json"}, s, &stdout, &stderr)
	if code != exitInterrupted {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, exitInterrupted, stderr.String())
	}

	var decoded struct {
		Interrupted bool            `json:"interrupted"`
		Summary     scanner.Summary `json:"summary"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid partial JSON: %v\nraw:\n%s", err, stdout.String())
	}
	if !decoded.Interrupted || decoded.Summary.Open != 1 {
		t.Fatalf("unexpected partial report: %+v", decoded)
	}
}
