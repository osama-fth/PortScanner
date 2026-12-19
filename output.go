package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/osama-fth/PortScanner/internal/scanner"
)

func filterResults(results []scanner.PortResult, showFiltered bool) []scanner.PortResult {
	filtered := make([]scanner.PortResult, 0)
	for _, r := range results {
		switch r.State {
		case scanner.StateOpen, scanner.StateError:
			filtered = append(filtered, r)
		case scanner.StateFiltered:
			if showFiltered {
				filtered = append(filtered, r)
			}
		}
	}
	return filtered
}

func writeJSONReport(w io.Writer, report scanner.Report, showFiltered bool) error {
	out := report
	out.Results = filterResults(report.Results, showFiltered)

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func writeTextReport(w io.Writer, report scanner.Report, showFiltered bool) error {
	header := "--- Scansione Completata ---"
	if report.Interrupted {
		header = "--- Scansione Interrotta (Risultati Parziali) ---"
	}

	if _, err := fmt.Fprintln(w, header); err != nil {
		return err
	}

	if report.Target != report.ResolvedIP {
		if _, err := fmt.Fprintf(w, "Target: %s (%s)\n", report.Target, report.ResolvedIP); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "Target: %s\n", report.Target); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(w, "Riepilogo: %d/%d scansionate | %d aperte | %d chiuse | %d filtrate | %d errori\n",
		report.Summary.Scanned,
		report.Summary.Total,
		report.Summary.Open,
		report.Summary.Closed,
		report.Summary.Filtered,
		report.Summary.Errors,
	); err != nil {
		return err
	}

	var openPorts, filteredPorts, errorPorts []scanner.PortResult
	for _, r := range report.Results {
		switch r.State {
		case scanner.StateOpen:
			openPorts = append(openPorts, r)
		case scanner.StateFiltered:
			filteredPorts = append(filteredPorts, r)
		case scanner.StateError:
			errorPorts = append(errorPorts, r)
		}
	}

	if len(openPorts) == 0 {
		if _, err := fmt.Fprintln(w, "Nessuna porta aperta trovata."); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "\nPorte aperte (%d):\n", len(openPorts)); err != nil {
			return err
		}
		for _, r := range openPorts {
			if r.Banner != "" {
				if _, err := fmt.Fprintf(w, "- Porta %d aperta | banner: %s\n", r.Port, r.Banner); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprintf(w, "- Porta %d aperta\n", r.Port); err != nil {
					return err
				}
			}
		}
	}

	if showFiltered && len(filteredPorts) > 0 {
		if _, err := fmt.Fprintf(w, "\nPorte filtrate/timeout (%d):\n", len(filteredPorts)); err != nil {
			return err
		}
		for _, r := range filteredPorts {
			if _, err := fmt.Fprintf(w, "- Porta %d filtrata (timeout)\n", r.Port); err != nil {
				return err
			}
		}
	}

	if len(errorPorts) > 0 {
		if _, err := fmt.Fprintf(w, "\nErrori di scansione (%d):\n", len(errorPorts)); err != nil {
			return err
		}
		for _, r := range errorPorts {
			if _, err := fmt.Fprintf(w, "- Porta %d errore: %s\n", r.Port, r.Error); err != nil {
				return err
			}
		}
	}

	dur := report.Duration.Round(100 * time.Microsecond)
	if report.Duration >= time.Second {
		dur = report.Duration.Round(time.Millisecond)
	}
	_, err := fmt.Fprintf(w, "\nTempo totale: %s\n", dur)
	return err
}
