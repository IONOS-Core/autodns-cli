package cmd

import (
	"fmt"
	"os"

	"github.com/ionos-core/autodns-cli/internal/api"
	"github.com/ionos-core/autodns-cli/internal/config"
	"github.com/ionos-core/autodns-cli/internal/output"
	"github.com/spf13/cobra"
)

var (
	noVerify bool
	jsonOut  bool
	debug    bool
	version  = "dev"
)

var rootCmd = &cobra.Command{
	Use:     "autodns-cli",
	Short:   "CLI for the InternetX AutoDNS API",
	Long:    "Manage DNSSEC delegation signers and zone delegation via the AutoDNS JSON API.",
	Version: version,
}

// SetVersion sets the version string (called from main).
func SetVersion(v string) {
	version = v
	rootCmd.Version = v
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().BoolVar(&noVerify, "no-verify", false, "skip DNS pre-flight verification")
	rootCmd.PersistentFlags().BoolVarP(&jsonOut, "json", "J", false, "output in JSON format")
	rootCmd.PersistentFlags().BoolVar(&debug, "debug", false, "output full HTTP request and response to stderr")
}

func newPrinter() *output.Printer {
	return output.New(jsonOut)
}

func newAPIClient() (*api.Client, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	client := api.NewClient(cfg.URL, cfg.Username, cfg.Password, cfg.Context)
	client.Debug = debug
	return client, nil
}
