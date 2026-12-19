package scanner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxWorkers            = 10000
	defaultBannerMaxBytes = 256
	maxDefaultBannerWait  = 500 * time.Millisecond
	minResolveTimeout     = 5 * time.Second
)

// PortState represents the outcome of probing a single TCP port.
type PortState string

const (
	StateOpen     PortState = "open"
	StateClosed   PortState = "closed"
	StateFiltered PortState = "filtered"
	StateError    PortState = "error"
)

// EventKind categorizes real-time scan notifications passed to Config.OnEvent.
type EventKind string

const (
	EventOpen     EventKind = "open"
	EventRetry    EventKind = "retry"
	EventFiltered EventKind = "filtered"
	EventError    EventKind = "error"
)

// Event describes a noteworthy occurrence while scanning a port.
type Event struct {
	Kind    EventKind
	Port    int
	Attempt int
	Retries int
	Banner  string
	Err     error
}

// Config configures a single Scan execution.
type Config struct {
	Host           string
	Ports          []int
	Workers        int
	Timeout        time.Duration
	Retries        int
	RateLimit      float64 // Maximum dial attempts per second; 0 disables throttling.
	GrabBanner     bool
	BannerTimeout  time.Duration // Optional; defaults to min(Timeout, 500ms).
	BannerMaxBytes int           // Optional; defaults to 256 bytes.
	OnProgress     func(scanned, total int64)
	OnEvent        func(Event)
}

// Validate checks Config invariants before starting any network work.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("host target vuoto")
	}
	if len(c.Ports) == 0 {
		return fmt.Errorf("nessuna porta specificata")
	}
	for _, p := range c.Ports {
		if p < MinPort || p > MaxPort {
			return fmt.Errorf("porta fuori intervallo %d (ammessi %d-%d)", p, MinPort, MaxPort)
		}
	}
	if c.Workers < 1 || c.Workers > MaxWorkers {
		return fmt.Errorf("numero di worker non valido %d (ammessi 1-%d)", c.Workers, MaxWorkers)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout deve essere > 0 (ricevuto %s)", c.Timeout)
	}
	if c.Retries < 0 {
		return fmt.Errorf("retries deve essere >= 0 (ricevuto %d)", c.Retries)
	}
	if c.RateLimit < 0 || math.IsNaN(c.RateLimit) || math.IsInf(c.RateLimit, 0) {
		return fmt.Errorf("rate limit non valido: %v", c.RateLimit)
	}
	if c.RateLimit > 0 && c.RateLimit < 0.01 {
		return fmt.Errorf("rate limit troppo basso %v (minimo 0.01 req/s, oppure 0 per illimitato)", c.RateLimit)
	}
	if c.BannerTimeout < 0 {
		return fmt.Errorf("banner timeout deve essere >= 0 (ricevuto %s)", c.BannerTimeout)
	}
	if c.BannerMaxBytes < 0 {
		return fmt.Errorf("banner max bytes deve essere >= 0 (ricevuto %d)", c.BannerMaxBytes)
	}
	return nil
}

// PortResult stores the probe result for a single port.
type PortResult struct {
	Port   int       `json:"port"`
	State  PortState `json:"state"`
	Banner string    `json:"banner,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// Summary aggregates counts across all scanned ports.
type Summary struct {
	Total            int  `json:"total"`
	Scanned          int  `json:"scanned"`
	Open             int  `json:"open"`
	Closed           int  `json:"closed"`
	Filtered         int  `json:"filtered"`
	Errors           int  `json:"errors"`
	ResourceLimitHit bool `json:"resource_limit_hit"`
}

// Report is the complete output of a Scan run.
type Report struct {
	Target      string        `json:"target"`
	ResolvedIP  string        `json:"resolved_ip"`
	StartedAt   time.Time     `json:"started_at"`
	DurationMs  int64         `json:"duration_ms"`
	Duration    time.Duration `json:"-"`
	Interrupted bool          `json:"interrupted"`
	Summary     Summary       `json:"summary"`
	Results     []PortResult  `json:"results"`
}

// DialFunc matches (*net.Dialer).DialContext for dependency injection in tests.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// LookupFunc matches (*net.Resolver).LookupIPAddr for dependency injection in tests.
type LookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// Scanner executes concurrent TCP port scans.
type Scanner struct {
	DialContext  DialFunc
	LookupIPAddr LookupFunc
}

// New returns a Scanner backed by the Go standard library network stack.
func New() *Scanner {
	dialer := &net.Dialer{}
	return &Scanner{
		DialContext:  dialer.DialContext,
		LookupIPAddr: net.DefaultResolver.LookupIPAddr,
	}
}

type probeOutcome struct {
	result        PortResult
	resourceLimit bool
}

// Scan validates cfg, resolves cfg.Host once, and probes all configured ports concurrently.
// Context cancellation stops remaining probes cleanly and returns a partial Report with Interrupted=true.
func (s *Scanner) Scan(ctx context.Context, cfg Config) (Report, error) {
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}

	host := strings.TrimSpace(cfg.Host)
	resolvedIP, err := s.resolveTarget(ctx, host, cfg.Timeout)
	if err != nil {
		return Report{}, err
	}

	ports := normalizePorts(cfg.Ports)
	workers := min(cfg.Workers, len(ports))
	bannerTimeout := cfg.BannerTimeout
	if bannerTimeout == 0 {
		bannerTimeout = min(cfg.Timeout, maxDefaultBannerWait)
	}
	bannerMaxBytes := cfg.BannerMaxBytes
	if bannerMaxBytes == 0 {
		bannerMaxBytes = defaultBannerMaxBytes
	}

	var limiter *rateLimiter
	if cfg.RateLimit > 0 {
		limiter = newRateLimiter(cfg.RateLimit)
		defer limiter.Stop()
	}

	var eventMu sync.Mutex
	emit := func(ev Event) {
		if cfg.OnEvent == nil {
			return
		}
		eventMu.Lock()
		cfg.OnEvent(ev)
		eventMu.Unlock()
	}

	startedAt := time.Now()
	jobs := make(chan int, workers)
	outcomes := make(chan probeOutcome, workers)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if ctx.Err() != nil {
					return
				}
				outcome, completed := s.probePort(ctx, resolvedIP, port, cfg, bannerTimeout, bannerMaxBytes, limiter, emit)
				if !completed {
					return
				}
				outcomes <- outcome
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, port := range ports {
			select {
			case <-ctx.Done():
				return
			case jobs <- port:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(outcomes)
	}()

	report := Report{
		Target:     host,
		ResolvedIP: resolvedIP,
		StartedAt:  startedAt,
		Summary: Summary{
			Total: len(ports),
		},
		Results: make([]PortResult, 0, len(ports)),
	}

	total := int64(len(ports))
	var scanned int64
	for out := range outcomes {
		scanned++
		report.Summary.Scanned++
		if out.resourceLimit {
			report.Summary.ResourceLimitHit = true
		}
		switch out.result.State {
		case StateOpen:
			report.Summary.Open++
		case StateClosed:
			report.Summary.Closed++
		case StateFiltered:
			report.Summary.Filtered++
		case StateError:
			report.Summary.Errors++
		}
		report.Results = append(report.Results, out.result)
		if cfg.OnProgress != nil {
			cfg.OnProgress(scanned, total)
		}
	}

	slices.SortFunc(report.Results, func(a, b PortResult) int {
		return a.Port - b.Port
	})

	report.Duration = time.Since(startedAt)
	report.DurationMs = report.Duration.Milliseconds()
	report.Interrupted = ctx.Err() != nil
	return report, nil
}

func (s *Scanner) resolveTarget(ctx context.Context, host string, dialTimeout time.Duration) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), nil
	}

	lookup := s.LookupIPAddr
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}

	resolveTimeout := max(dialTimeout*2, minResolveTimeout)
	resolveCtx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()

	addrs, err := lookup(resolveCtx, host)
	if err != nil {
		return "", fmt.Errorf("risoluzione DNS fallita per %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("nessun indirizzo IP trovato per %q", host)
	}

	// Prefer IPv4 when available for predictable dual-stack behavior.
	for _, a := range addrs {
		if a.IP != nil && a.IP.To4() != nil {
			return a.IP.String(), nil
		}
	}
	for _, a := range addrs {
		if a.IP != nil {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("nessun indirizzo IP valido trovato per %q", host)
}

func (s *Scanner) probePort(
	ctx context.Context,
	resolvedIP string,
	port int,
	cfg Config,
	bannerTimeout time.Duration,
	bannerMaxBytes int,
	limiter *rateLimiter,
	emit func(Event),
) (probeOutcome, bool) {
	dial := s.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	address := net.JoinHostPort(resolvedIP, strconv.Itoa(port))

	for attempt := 0; attempt <= cfg.Retries; attempt++ {
		if ctx.Err() != nil {
			return probeOutcome{}, false
		}
		if limiter != nil {
			if err := limiter.Wait(ctx); err != nil {
				return probeOutcome{}, false
			}
		}

		dialCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		conn, err := dial(dialCtx, "tcp", address)
		cancel()

		if err == nil {
			var banner string
			if cfg.GrabBanner {
				banner = grabBanner(conn, bannerTimeout, bannerMaxBytes)
			}
			_ = conn.Close()
			emit(Event{Kind: EventOpen, Port: port, Banner: banner})
			return probeOutcome{
				result: PortResult{Port: port, State: StateOpen, Banner: banner},
			}, true
		}

		if ctx.Err() != nil {
			return probeOutcome{}, false
		}

		if isTimeoutError(err) {
			if attempt < cfg.Retries {
				emit(Event{Kind: EventRetry, Port: port, Attempt: attempt + 1, Retries: cfg.Retries, Err: err})
				continue
			}
			emit(Event{Kind: EventFiltered, Port: port, Err: err})
			return probeOutcome{
				result: PortResult{Port: port, State: StateFiltered},
			}, true
		}

		if isConnRefused(err) {
			return probeOutcome{
				result: PortResult{Port: port, State: StateClosed},
			}, true
		}

		resLimit := isResourceLimitError(err)
		emit(Event{Kind: EventError, Port: port, Err: err})
		return probeOutcome{
			result:        PortResult{Port: port, State: StateError, Error: err.Error()},
			resourceLimit: resLimit,
		}, true
	}

	return probeOutcome{
		result: PortResult{Port: port, State: StateFiltered},
	}, true
}

func normalizePorts(ports []int) []int {
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func grabBanner(conn net.Conn, timeout time.Duration, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, maxBytes)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return ""
	}
	return sanitizeBanner(buf[:n])
}

// sanitizeBanner removes ANSI escape sequences and non-printable control characters
// so untrusted remote banners cannot inject terminal escape payloads.
func sanitizeBanner(raw []byte) string {
	stripped := stripANSIEscapes(raw)

	var b strings.Builder
	b.Grow(len(stripped))
	lastSpace := true

	for i := 0; i < len(stripped); {
		r, size := utf8.DecodeRune(stripped[i:])
		i += size

		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}

		if r == utf8.RuneError && size == 1 {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || !unicode.IsPrint(r) {
			continue
		}

		b.WriteRune(r)
		lastSpace = false
	}

	return strings.TrimSpace(b.String())
}

func stripANSIEscapes(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != 0x1b { // ESC
			out = append(out, raw[i])
			i++
			continue
		}
		if i+1 >= len(raw) {
			break
		}
		switch raw[i+1] {
		case '[': // CSI sequence: ESC [ ... final byte 0x40..0x7E
			i += 2
			for i < len(raw) && (raw[i] < 0x40 || raw[i] > 0x7e) {
				i++
			}
			if i < len(raw) {
				i++
			}
		case ']': // OSC sequence: ESC ] ... BEL (0x07) or ST (ESC \)
			i += 2
			for i < len(raw) {
				if raw[i] == 0x07 {
					i++
					break
				}
				if raw[i] == 0x1b && i+1 < len(raw) && raw[i+1] == '\\' {
					i += 2
					break
				}
				i++
			}
		default: // Two-byte ESC sequence
			i += 2
		}
	}
	return out
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func isResourceLimitError(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS)
}

type rateLimiter struct {
	tokens chan struct{}
	done   chan struct{}
	once   sync.Once
}

func newRateLimiter(ratePerSec float64) *rateLimiter {
	interval := time.Duration(float64(time.Second) / ratePerSec)
	if interval < time.Nanosecond {
		interval = time.Nanosecond
	}

	rl := &rateLimiter{
		tokens: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	// Allow the first probe immediately.
	rl.tokens <- struct{}{}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-rl.done:
				return
			case <-ticker.C:
				select {
				case rl.tokens <- struct{}{}:
				default:
				}
			}
		}
	}()

	return rl
}

func (rl *rateLimiter) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-rl.tokens:
		return nil
	}
}

func (rl *rateLimiter) Stop() {
	rl.once.Do(func() {
		close(rl.done)
	})
}
