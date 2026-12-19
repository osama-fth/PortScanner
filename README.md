# PortScanner

![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat&logo=go)

Scanner TCP concorrente scritto in Go con la sola libreria standard, pensato per uso da terminale e pipeline DevSecOps.

## Funzionalità

- Scansione TCP concorrente con worker configurabili (IPv4 e IPv6, risoluzione DNS singola a monte).
- Selezione porte flessibile (`-ports 22,80,443,8000-8100`) o tramite intervallo (`-start`/`-end`).
- Classificazione degli stati: `open`, `closed` (RST), `filtered` (timeout) ed `error` (incluso il rilevamento esplicito di esaurimento file descriptor `EMFILE`/`ENOBUFS`).
- Retry applicato solo ai timeout, mai su connessioni rifiutate (`ECONNREFUSED`).
- Rate limiting opzionale (`-rate` tentativi/secondo) e banner grabbing read-only (`-banner`) con sanitizzazione delle sequenze ANSI e dei caratteri di controllo.
- Output strutturato `text` o `json` su `stdout`, separato da progress bar, log `-verbose` e warning su `stderr`.
- Gestione pulita di `SIGINT`/`SIGTERM` con stampa dei risultati parziali (exit code `130`).

## Build e Test

```bash
go build -o portscanner .
go test -race -v ./...
go vet ./...
```

## Utilizzo

```bash
./portscanner [flags]
```

### Flag disponibili

| Flag | Tipo | Default | Descrizione |
|------|------|---------|-------------|
| `-host` | string | `127.0.0.1` | Hostname o indirizzo IPv4/IPv6 target |
| `-ports` | string | `""` | Lista o intervalli di porte (es. `22,80,443,8000-8100`); non combinabile con `-start`/`-end` |
| `-start` | int | `1` | Porta iniziale (usata se `-ports` è vuoto) |
| `-end` | int | `1024` | Porta finale (usata se `-ports` è vuoto) |
| `-workers` | int | `100` | Numero di worker concorrenti (`1-10000`) |
| `-timeout` | int | `500` | Timeout per singola connessione in millisecondi (`> 0`) |
| `-retries` | int | `0` | Retry su timeout (`>= 0`) |
| `-rate` | float | `0` | Limite massimo di tentativi/secondo (`0` = illimitato, minimo `0.01`) |
| `-banner` | bool | `false` | Cattura il banner iniziale read-only sulle porte aperte (max 256 byte) |
| `-format` | string | `text` | Formato output su `stdout`: `text` oppure `json` |
| `-show-filtered` | bool | `false` | Include le porte `filtered` (timeout) nel dettaglio dell'output |
| `-verbose` | bool | `false` | Log dettagliati per evento su `stderr` |
| `-progress` | bool | `true` | Progress bar su `stderr` (disattivata con `-verbose` o `-format json`) |

### Codici di uscita

- `0`: scansione completata (oppure `-h`/`--help`).
- `1`: errore runtime (es. risoluzione DNS fallita o errore di scrittura).
- `2`: flag o argomenti non validi.
- `130`: scansione interrotta da `SIGINT`/`SIGTERM` (risultati parziali emessi su `stdout`).

### Esempi

Scansione rapida di porte specifiche su localhost con banner grabbing:
```bash
./portscanner -host 127.0.0.1 -ports 22,80,443,8000-8100 -banner
```

Scansione di un target IPv6:
```bash
./portscanner -host ::1 -ports 80,443,5432
```

Output JSON pronto per `jq` o CI/CD (con rate limit e porte filtrate visibili):
```bash
./portscanner -host scanme.nmap.org -ports 22,80,443,9929 -rate 20 -show-filtered -format json | jq '.summary'
```

Scansione di un intervallo ampio con retry sui timeout:
```bash
./portscanner -host 192.168.1.1 -start 1 -end 1024 -workers 200 -timeout 300 -retries 1
```

## Struttura del progetto

- [main.go](main.go): parsing dei flag, gestione segnali e wiring CLI.
- [output.go](output.go): formatter `text` e `json` su `stdout`.
- [internal/scanner/ports.go](internal/scanner/ports.go): parser e validazione specifiche porte.
- [internal/scanner/scanner.go](internal/scanner/scanner.go): motore di scansione, risoluzione DNS, rate limiter e sanitizzazione banner.

## Note operative

- **Limiti del sistema operativo**: con valori alti di `-workers`, macOS e Linux possono esaurire i file descriptor (`ulimit -n`). Lo scanner segnala l'evento su `stderr` e imposta `resource_limit_hit: true` nel riepilogo JSON invece di ignorare silenziosamente gli errori.
- **Uso responsabile**: esegui scansioni solo su host e reti di tua proprietà o per cui disponi di autorizzazione esplicita.
