package cmd

import (
	"fmt"

	"github.com/ionos-core/autodns-cli/internal/api"
	"github.com/ionos-core/autodns-cli/internal/output"
	"github.com/spf13/cobra"
)

var dsClearCmd = &cobra.Command{
	Use:   "clear <domain>",
	Short: "Remove all DNSSEC data from a domain",
	Long:  "Remove all DNSSEC key material from a domain at the registry.",
	Args:  cobra.ExactArgs(1),
	RunE:  runDSClear,
}

func init() {
	dsCmd.AddCommand(dsClearCmd)
}

func runDSClear(cmd *cobra.Command, args []string) error {
	domain := args[0]
	out := newPrinter()

	out.Info("Removing all DNSSEC data for %s", domain)

	client, err := newAPIClient()
	if err != nil {
		return err
	}

	resp, err := client.UpdateDNSSEC(domain, []api.DNSSecData{})
	if err != nil {
		return fmt.Errorf("clearing DNSSEC: %w", err)
	}

	out.Success("All DNSSEC data removed (status: %s, job: %s, stid: %s)", resp.Status.Type, resp.Object.Value, resp.HeaderSTID)

	out.Result(output.JSONResult{
		Success:     true,
		Domain:      domain,
		Action:      "ds_clear",
		Message:     fmt.Sprintf("all DNSSEC data removed, job %s", resp.Object.Value),
		APIResponse: resp,
	})

	return nil
}
