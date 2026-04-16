package cmd

import (
	"fmt"

	"github.com/ionos-core/autodns-cli/internal/api"
	"github.com/ionos-core/autodns-cli/internal/output"
	"github.com/spf13/cobra"
)

var (
	dsRemoveAlgorithm int
	dsRemoveFlags     int
	dsRemoveProtocol  int
	dsRemovePublicKey string
)

var dsRemoveCmd = &cobra.Command{
	Use:   "remove <domain>",
	Short: "Remove specific DNSKEY material from a domain",
	Long: `Remove specific DNSKEY material from a domain's DNSSEC configuration.
Used after a key rollover wait period to remove the old key.

Refuses to remove the last key — use 'ds clear' to remove all DNSSEC data.`,
	Args: cobra.ExactArgs(1),
	RunE: runDSRemove,
}

func init() {
	dsRemoveCmd.Flags().IntVar(&dsRemoveAlgorithm, "algorithm", 0, "DNSSEC algorithm number")
	dsRemoveCmd.Flags().IntVar(&dsRemoveFlags, "flags", 0, "DNSKEY flags (256=ZSK, 257=KSK)")
	dsRemoveCmd.Flags().IntVar(&dsRemoveProtocol, "protocol", 3, "DNSKEY protocol (must be 3)")
	dsRemoveCmd.Flags().StringVar(&dsRemovePublicKey, "public-key", "", "base64-encoded public key to remove")

	dsRemoveCmd.MarkFlagRequired("algorithm")
	dsRemoveCmd.MarkFlagRequired("flags")
	dsRemoveCmd.MarkFlagRequired("public-key")

	dsCmd.AddCommand(dsRemoveCmd)
}

func runDSRemove(cmd *cobra.Command, args []string) error {
	domain := args[0]
	out := newPrinter()

	if err := validateDSInput(dsRemoveAlgorithm, dsRemoveFlags, dsRemoveProtocol, dsRemovePublicKey); err != nil {
		return err
	}

	out.Info("Removing DNSKEY material from %s (algorithm=%d, flags=%d)", domain, dsRemoveAlgorithm, dsRemoveFlags)

	client, err := newAPIClient()
	if err != nil {
		return err
	}

	// Fetch current DNSSEC data
	out.Info("Fetching current DNSSEC configuration...")
	domainInfo, err := client.GetDomain(domain)
	if err != nil {
		return fmt.Errorf("fetching domain info: %w", err)
	}

	targetKey := api.DNSSecData{
		Algorithm: dsRemoveAlgorithm,
		Flags:     dsRemoveFlags,
		Protocol:  dsRemoveProtocol,
		PublicKey: dsRemovePublicKey,
	}

	// Find and remove the matching key
	var remaining []api.DNSSecData
	found := false
	for _, existing := range domainInfo.DNSSecData {
		if keysEqual(existing, targetKey) {
			found = true
			continue
		}
		remaining = append(remaining, existing)
	}

	if !found {
		return fmt.Errorf("specified key material not found in current DNSSEC configuration")
	}

	if len(remaining) == 0 {
		return fmt.Errorf("cannot remove the last key; use 'ds clear' to remove all DNSSEC data")
	}

	out.Info("Updating DNSSEC configuration (%d keys remaining)...", len(remaining))
	resp, err := client.UpdateDNSSEC(domain, remaining)
	if err != nil {
		return fmt.Errorf("updating DNSSEC: %w", err)
	}

	out.Success("DNSSEC update submitted (status: %s, job: %s, stid: %s)", resp.Status.Type, resp.Object.Value, resp.HeaderSTID)
	out.Info("Remaining keys:")
	for _, k := range remaining {
		out.Info("  algorithm=%d flags=%d", k.Algorithm, k.Flags)
	}

	out.Result(output.JSONResult{
		Success:     true,
		Domain:      domain,
		Action:      "ds_remove",
		Message:     fmt.Sprintf("key removed, %d keys remaining, job %s", len(remaining), resp.Object.Value),
		APIResponse: resp,
	})

	return nil
}
