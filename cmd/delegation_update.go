package cmd

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ionos-core/autodns-cli/internal/api"
	dnsverify "github.com/ionos-core/autodns-cli/internal/dns"
	"github.com/ionos-core/autodns-cli/internal/output"
	"github.com/spf13/cobra"
)

var delegationNS []string

var hostnameRegex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

var delegationUpdateCmd = &cobra.Command{
	Use:   "update <domain>",
	Short: "Change nameserver delegation at the registry",
	Long: `Update the nameserver delegation for a domain at the TLD/registry level.

By default, verifies that each nameserver serves the zone authoritatively
before submitting the change. Use --no-verify to skip.`,
	Args: cobra.ExactArgs(1),
	RunE: runDelegationUpdate,
}

func init() {
	delegationUpdateCmd.Flags().StringArrayVar(&delegationNS, "ns", nil, "nameserver hostname (specify multiple times)")
	delegationUpdateCmd.MarkFlagRequired("ns")
	delegationCmd.AddCommand(delegationUpdateCmd)
}

func runDelegationUpdate(cmd *cobra.Command, args []string) error {
	domain := args[0]
	out := newPrinter()

	// Input validation
	if len(delegationNS) < 2 {
		return fmt.Errorf("at least 2 nameservers required, got %d", len(delegationNS))
	}

	for _, ns := range delegationNS {
		ns = strings.TrimSuffix(ns, ".")
		if !hostnameRegex.MatchString(ns) {
			return fmt.Errorf("invalid nameserver hostname: %s", ns)
		}
	}

	out.Info("Updating delegation for %s to: %s", domain, strings.Join(delegationNS, ", "))

	// Pre-flight verification
	var warnings []string
	if !noVerify {
		out.Info("Verifying nameservers serve %s authoritatively...", domain)
		result, err := dnsverify.VerifyDelegation(domain, delegationNS)
		if err != nil {
			return fmt.Errorf("pre-flight verification failed: %w", err)
		}

		for _, d := range result.Details {
			out.Info("  %s", d)
		}
		for _, w := range result.Warnings {
			out.Warn("%s", w)
		}
		warnings = result.Warnings

		if !result.Passed {
			return fmt.Errorf("delegation verification failed; nameservers are not serving %s authoritatively", domain)
		}
		out.Success("All nameservers verified")
	}

	// API call
	client, err := newAPIClient()
	if err != nil {
		return err
	}

	nameservers := make([]api.Nameserver, len(delegationNS))
	for i, ns := range delegationNS {
		nameservers[i] = api.Nameserver{Name: ns}
	}

	out.Info("Submitting delegation update...")
	resp, err := client.UpdateNameservers(domain, nameservers)
	if err != nil {
		return fmt.Errorf("updating nameservers: %w", err)
	}

	out.Success("Delegation update submitted (status: %s, job: %s, stid: %s)", resp.Status.Type, resp.Object.Value, resp.HeaderSTID)

	out.Result(output.JSONResult{
		Success:     true,
		Domain:      domain,
		Action:      "delegation_update",
		Message:     fmt.Sprintf("delegation update submitted, job %s", resp.Object.Value),
		Warnings:    warnings,
		APIResponse: resp,
	})

	return nil
}
