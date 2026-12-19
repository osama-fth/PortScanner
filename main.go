package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/osama-fth/PortScanner/internal/scanner"
)

const (
	exitOK          = 0
	exitRuntimeErr  = 1
	exitUsageErr    = 2
	exitInterrupted = 130

	progressMinInterval = 100 * time.Millisecond
)

type cliOptions struct {
	scanCfg      scanner.Config
	format       string
	showFiltered bool
	verbose      bool
	showProgress bool
}

func parseCLI(args []string, stderr io.Writer) (cliOptions, bool, error) {
	fs := flag.NewFlagSet("portscanner", flag.ContinueOnError)
	fs.SetOutput(stderr)

	host := fs.String("host", "127.0.0.1", "Host o indirizzo IPv4/IPv6 da scansionare")
	portsSpec := fs.String("ports", "", "Lista/intervalli di porte (es. 22,80,443,8000-8100)")
	startPort := fs.Int("start", 1, "Porta iniziale (usata se -ports non è specificato)")
	endPort := fs.Int("end", 1024, "Porta finale (usata se -ports non è specificato)")
	workers := fs.Int("workers", 100, "Numero di worker concorrenti (1-10000)")
	timeoutMs := fs.Int("timeout", 500, "Timeout per connessione in millisecondi (> 0)")
	retries := fs.Int("retries", 0, "Numero di retry solo su timeout (>= 0)")
	rateLimit := fs.Float64("rate", 0, "Limite massimo tentativi/secondo (0 = illimitato)")
	grabBanner := fs.Bool("banner", false, "Cattura banner read-only sulle porte aperte")
	format := fs.String("format", "text", "Formato output su stdout: text | json")
	showFiltered := fs.Bool("show-filtered", false, "Includi le porte filtrate (timeout) nell'output")
	verbose := fs.Bool("verbose", false, "Mostra eventi dettagliati su stderr")
	showProgress := fs.Bool("progress", true, "Mostra progress bar su stderr (disabilitata con -verbose o -format json)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cliOptions{}, true, nil
		}
		return cliOptions{}, false, err
	}

	if fs.NArg() > 0 {
		return cliOptions{}, false, fmt.Errorf("argomenti posizionali non supportati: %v (usa -host <target>)", fs.Args())
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	if setFlags["ports"] && (setFlags["start"] || setFlags["end"]) {
		return cliOptions{}, false, fmt.Errorf("non puoi combinare -ports con -start/-end")
	}

	normalizedFormat := strings.ToLower(strings.TrimSpace(*format))
	if normalizedFormat != "text" && normalizedFormat != "json" {
		return cliOptions{}, false, fmt.Errorf("formato non valido %q: valori ammessi text, json", *format)
	}

	var (
		ports []int
		err   error
	)
	if setFlags["ports"] || strings.TrimSpace(*portsSpec) != "" {
		ports, err = scanner.ParsePorts(*portsSpec)
	} else {
		ports, err = scanner.PortRange(*startPort, *endPort)
	}
	if err != nil {
		return cliOptions{}, false, err
	}

	cfg := scanner.Config{
		Host:       *host,
		Ports:      ports,
		Workers:    *workers,
		Timeout:    time.Duration(*timeoutMs) * time.Millisecond,
		Retries:    *retries,
		RateLimit:  *rateLimit,
		GrabBanner: *grabBanner,
	}
	if err := cfg.Validate(); err != nil {
		return cliOptions{}, false, err
	}

	progressEnabled := *showProgress && !*verbose && normalizedFormat != "json"

	return cliOptions{
		scanCfg:      cfg,
		format:       normalizedFormat,
		showFiltered: *showFiltered,
		verbose:      *verbose,
		showProgress: progressEnabled,
	}, false, nil
}

func run(ctx context.Context, args []string, s *scanner.Scanner, stdout, stderr io.Writer) int {
	opts, helpRequested, err := parseCLI(args, stderr)
	if helpRequested {
		return exitOK
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Errore: %v\n", err)
		return exitUsageErr
	}

	if opts.format == "text" {
		_, _ = fmt.Fprintf(stderr, "Avvio scansione TCP su %s (%d porte, workers: %d, timeout: %s)\n",
			opts.scanCfg.Host, len(opts.scanCfg.Ports), min(opts.scanCfg.Workers, len(opts.scanCfg.Ports)), opts.scanCfg.Timeout)
	}

	var lastProgress time.Time
	var drewProgress bool
	if opts.showProgress {
		opts.scanCfg.OnProgress = func(scanned, total int64) {
			now := time.Now()
			if scanned == total || now.Sub(lastProgress) >= progressMinInterval {
				percent := float64(scanned) / float64(total) * 100
				_, _ = fmt.Fprintf(stderr, "\r[Progress] %.1f%% (%d/%d)", percent, scanned, total)
				lastProgress = now
				drewProgress = true
			}
		}
	}

	if opts.verbose {
		opts.scanCfg.OnEvent = func(ev scanner.Event) {
			switch ev.Kind {
			case scanner.EventOpen:
				if ev.Banner != "" {
					_, _ = fmt.Fprintf(stderr, "[FOUND] Porta %d aperta | banner: %s\n", ev.Port, ev.Banner)
				} else {
					_, _ = fmt.Fprintf(stderr, "[FOUND] Porta %d aperta\n", ev.Port)
				}
			case scanner.EventRetry:
				_, _ = fmt.Fprintf(stderr, "[RETRY] TCP %d (tentativo %d/%d)\n", ev.Port, ev.Attempt, ev.Retries)
			case scanner.EventFiltered:
				_, _ = fmt.Fprintf(stderr, "[FILTERED] Porta %d timeout\n", ev.Port)
			case scanner.EventError:
				_, _ = fmt.Fprintf(stderr, "[ERR] Porta %d: %v\n", ev.Port, ev.Err)
			}
		}
	}

	report, err := s.Scan(ctx, opts.scanCfg)
	if drewProgress {
		_, _ = fmt.Fprintln(stderr)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "Errore durante la scansione: %v\n", err)
		return exitRuntimeErr
	}

	if report.Summary.ResourceLimitHit {
		_, _ = fmt.Fprintln(stderr, "[WARN] Raggiunto limite file descriptor/buffer di sistema (EMFILE/ENOBUFS): riduci -workers o aumenta ulimit -n per evitare falsi negativi.")
	}

	var writeErr error
	switch opts.format {
	case "json":
		writeErr = writeJSONReport(stdout, report, opts.showFiltered)
	default:
		writeErr = writeTextReport(stdout, report, opts.showFiltered)
	}
	if writeErr != nil {
		_, _ = fmt.Fprintf(stderr, "Errore scrittura output: %v\n", writeErr)
		return exitRuntimeErr
	}

	if report.Interrupted {
		return exitInterrupted
	}
	return exitOK
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(run(ctx, os.Args[1:], scanner.New(), os.Stdout, os.Stderr))
}
