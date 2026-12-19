package scanner

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

type fakeConn struct {
	net.Conn
	banner []byte
	read   bool
	closed atomic.Bool
}

func (f *fakeConn) Read(b []byte) (int, error) {
	if f.read || len(f.banner) == 0 {
		return 0, timeoutNetErr{}
	}
	f.read = true
	n := copy(b, f.banner)
	return n, nil
}

func (f *fakeConn) Close() error {
	f.closed.Store(true)
	return nil
}

func (f *fakeConn) SetReadDeadline(time.Time) error { return nil }

func TestScanner_ConfigValidation(t *testing.T) {
	s := New()
	valid := Config{
		Host:    "127.0.0.1",
		Ports:   []int{80},
		Workers: 10,
		Timeout: 100 * time.Millisecond,
		Retries: 0,
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"empty host", func(c *Config) { c.Host = "   " }},
		{"empty ports", func(c *Config) { c.Ports = nil }},
		{"port out of range low", func(c *Config) { c.Ports = []int{0} }},
		{"port out of range high", func(c *Config) { c.Ports = []int{65536} }},
		{"zero workers", func(c *Config) { c.Workers = 0 }},
		{"too many workers", func(c *Config) { c.Workers = MaxWorkers + 1 }},
		{"zero timeout", func(c *Config) { c.Timeout = 0 }},
		{"negative timeout", func(c *Config) { c.Timeout = -time.Millisecond }},
		{"negative retries (regression for nil-conn panic)", func(c *Config) { c.Retries = -1 }},
		{"negative rate limit", func(c *Config) { c.RateLimit = -5 }},
		{"absurdly small rate limit (overflow guard)", func(c *Config) { c.RateLimit = 1e-12 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mutate(&cfg)
			if _, err := s.Scan(context.Background(), cfg); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestScanner_ResolvesHostnameOnceAndSupportsIPv6(t *testing.T) {
	var lookupCalls atomic.Int32
	var seenAddrs []string
	var mu sync.Mutex

	s := &Scanner{
		LookupIPAddr: func(ctx context.Context, host string) ([]net.IPAddr, error) {
			lookupCalls.Add(1)
			return []net.IPAddr{{IP: net.ParseIP("2001:db8::1")}}, nil
		},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			seenAddrs = append(seenAddrs, address)
			mu.Unlock()
			return nil, syscall.ECONNREFUSED
		},
	}

	report, err := s.Scan(context.Background(), Config{
		Host:    "example.test",
		Ports:   []int{80, 443, 8080},
		Workers: 3,
		Timeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := lookupCalls.Load(); got != 1 {
		t.Fatalf("expected LookupIPAddr to be called once, got %d", got)
	}
	if report.ResolvedIP != "2001:db8::1" {
		t.Fatalf("ResolvedIP = %q, want 2001:db8::1", report.ResolvedIP)
	}

	for _, addr := range seenAddrs {
		if !strings.HasPrefix(addr, "[2001:db8::1]:") {
			t.Fatalf("expected IPv6 bracketed host:port, got %q", addr)
		}
	}
}

func TestScanner_RetriesOnlyOnTimeoutAndClassifiesStates(t *testing.T) {
	var attempts sync.Map // port -> *atomic.Int32

	s := &Scanner{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			_, portStr, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			val, _ := attempts.LoadOrStore(portStr, &atomic.Int32{})
			n := val.(*atomic.Int32).Add(1)

			switch portStr {
			case "22": // Open immediately
				return &fakeConn{banner: []byte("SSH-2.0-Test\r\n")}, nil
			case "80": // Times out once, then opens on retry
				if n == 1 {
					return nil, timeoutNetErr{}
				}
				return &fakeConn{}, nil
			case "443": // Refused: must NOT retry
				return nil, syscall.ECONNREFUSED
			case "8080": // Always times out -> filtered
				return nil, timeoutNetErr{}
			case "9000": // Local FD exhaustion -> error + ResourceLimitHit
				return nil, syscall.EMFILE
			default:
				return nil, errors.New("unexpected port")
			}
		},
	}

	report, err := s.Scan(context.Background(), Config{
		Host:       "127.0.0.1",
		Ports:      []int{22, 80, 443, 8080, 9000},
		Workers:    5,
		Timeout:    100 * time.Millisecond,
		Retries:    2,
		GrabBanner: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if report.Summary.Total != 5 || report.Summary.Scanned != 5 {
		t.Fatalf("unexpected total/scanned: %+v", report.Summary)
	}
	if report.Summary.Open != 2 || report.Summary.Closed != 1 || report.Summary.Filtered != 1 || report.Summary.Errors != 1 {
		t.Fatalf("unexpected state counts: %+v", report.Summary)
	}
	if !report.Summary.ResourceLimitHit {
		t.Fatalf("expected ResourceLimitHit=true on EMFILE")
	}

	getAttempts := func(p string) int32 {
		v, ok := attempts.Load(p)
		if !ok {
			return 0
		}
		return v.(*atomic.Int32).Load()
	}

	if got := getAttempts("443"); got != 1 {
		t.Fatalf("closed port 443 should not retry, attempts = %d", got)
	}
	if got := getAttempts("80"); got != 2 {
		t.Fatalf("port 80 should succeed on retry #1 (2 attempts), got %d", got)
	}
	if got := getAttempts("8080"); got != 3 {
		t.Fatalf("filtered port 8080 should make 1 + retries attempts (3), got %d", got)
	}

	if report.Results[0].Port != 22 || report.Results[0].State != StateOpen || report.Results[0].Banner != "SSH-2.0-Test" {
		t.Fatalf("unexpected result for port 22: %+v", report.Results[0])
	}
}

func TestSanitizeBanner_StripsANSIAndControlChars(t *testing.T) {
	raw := []byte("\x1b[31mEvil\x1b[0m\x1b]0;pwned\x07\r\nSSH-2.0\tOpenSSH\x00\x7f  ")
	got := sanitizeBanner(raw)
	want := "Evil SSH-2.0 OpenSSH"
	if got != want {
		t.Fatalf("sanitizeBanner() = %q, want %q", got, want)
	}
}

func TestScanner_ContextCancellationReturnsPartialReport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dialed atomic.Int32
	s := &Scanner{
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			if dialed.Add(1) == 1 {
				return &fakeConn{}, nil
			}
			cancel()
			<-dctx.Done()
			return nil, dctx.Err()
		},
	}

	report, err := s.Scan(ctx, Config{
		Host:    "127.0.0.1",
		Ports:   []int{1, 2, 3, 4, 5},
		Workers: 1,
		Timeout: time.Second,
	})
	if err != nil {
		t.Fatalf("cancellation should return partial report without fatal error, got: %v", err)
	}
	if !report.Interrupted {
		t.Fatalf("expected Interrupted=true")
	}
	if report.Summary.Open != 1 {
		t.Fatalf("expected 1 open port before cancellation, got %d", report.Summary.Open)
	}
	if report.Summary.Scanned >= report.Summary.Total {
		t.Fatalf("expected partial scan, scanned=%d total=%d", report.Summary.Scanned, report.Summary.Total)
	}
}

func TestScanner_RateLimitThrottlesAttempts(t *testing.T) {
	s := &Scanner{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, syscall.ECONNREFUSED
		},
	}

	start := time.Now()
	_, err := s.Scan(context.Background(), Config{
		Host:      "127.0.0.1",
		Ports:     []int{1, 2, 3, 4},
		Workers:   4,
		Timeout:   100 * time.Millisecond,
		RateLimit: 20, // 50ms interval -> 4 ports take >= ~150ms (first immediate, 3 intervals)
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if elapsed < 120*time.Millisecond {
		t.Fatalf("rate limit did not throttle: 4 probes at 20/s completed in %v", elapsed)
	}
}

func TestScanner_LoopbackIntegration(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("220 test-service ready\r\n"))
			_ = conn.Close()
		}
	}()

	openPort := ln.Addr().(*net.TCPAddr).Port

	// Grab a closed port by opening and immediately closing a listener.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	report, err := New().Scan(context.Background(), Config{
		Host:       "127.0.0.1",
		Ports:      []int{openPort, closedPort},
		Workers:    2,
		Timeout:    500 * time.Millisecond,
		GrabBanner: true,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if report.Summary.Open != 1 || report.Summary.Closed != 1 {
		t.Fatalf("unexpected loopback summary: %+v (results: %+v)", report.Summary, report.Results)
	}

	var foundBanner string
	for _, r := range report.Results {
		if r.Port == openPort {
			foundBanner = r.Banner
		}
	}
	if foundBanner != "220 test-service ready" {
		t.Fatalf("banner = %q, want %q", foundBanner, "220 test-service ready")
	}
}
