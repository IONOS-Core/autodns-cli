package output

import (
	"encoding/json"
	"fmt"
	"os"
)

// Printer handles output formatting.
type Printer struct {
	JSONMode bool
}

// New creates a new Printer.
func New(jsonMode bool) *Printer {
	return &Printer{JSONMode: jsonMode}
}

// Info prints an informational message to stderr (human mode) or collects it (JSON mode).
func (p *Printer) Info(format string, args ...any) {
	if !p.JSONMode {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

// Warn prints a warning to stderr.
func (p *Printer) Warn(format string, args ...any) {
	if !p.JSONMode {
		fmt.Fprintf(os.Stderr, "WARNING: "+format+"\n", args...)
	}
}

// Error prints an error to stderr.
func (p *Printer) Error(format string, args ...any) {
	if !p.JSONMode {
		fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	}
}

// Success prints a success message to stderr.
func (p *Printer) Success(format string, args ...any) {
	if !p.JSONMode {
		fmt.Fprintf(os.Stderr, "OK: "+format+"\n", args...)
	}
}

// JSON outputs a value as JSON to stdout.
func (p *Printer) JSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Result outputs the final result. In JSON mode, encodes to stdout.
// In human mode, does nothing (messages already printed via Info/Success/etc).
func (p *Printer) Result(v any) {
	if p.JSONMode {
		p.JSON(v)
	}
}

// JSONResult is a structured result for JSON output mode.
type JSONResult struct {
	Success      bool     `json:"success"`
	Domain       string   `json:"domain"`
	Action       string   `json:"action"`
	Message      string   `json:"message,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
	APIResponse  any      `json:"api_response,omitempty"`
	RolloverInfo *RolloverInfo `json:"rollover_info,omitempty"`
}

// RolloverInfo contains DS rollover timing information.
type RolloverInfo struct {
	IsRollover    bool   `json:"is_rollover"`
	ExistingDSTTL uint32 `json:"existing_ds_ttl,omitempty"`
	WaitSeconds   uint32 `json:"wait_seconds,omitempty"`
	Message       string `json:"message,omitempty"`
}
