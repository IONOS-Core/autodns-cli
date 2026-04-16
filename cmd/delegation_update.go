package cmd

import (
	"fmt"
	"net"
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

Each --ns flag takes a nameserver hostname, optionally followed by glue
IP addresses (space-separated):

  --ns "ns1.example.com 192.0.2.1 2001:db8::1"
  --ns "ns2.example.com 192.0.2.2"

By default, verifies that each nameserver serves the zone authoritatively
before submitting the change. Use --no-verify to skip.`,
	Args: cobra.ExactArgs(1),
	RunE: runDelegationUpdate,
}

func init() {
	delegationUpdateCmd.Flags().StringArrayVar(&delegationNS, "ns", nil, `nameserver: "hostname [ip1 ip2 ...]" (specify multiple times)`)
	delegationUpdateCmd.MarkFlagRequired("ns")
	delegationCmd.AddCommand(delegationUpdateCmd)
}

// parsedNS holds a parsed nameserver entry with optional glue addresses.
type parsedNS struct {
	Name        string
	IPAddresses []string
}

func parseNSEntries(entries []string) ([]parsedNS, error) {
	var result []parsedNS
	for _, entry := range entries {
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			return nil, fmt.Errorf("empty --ns value")
		}

		hostname := strings.TrimSuffix(fields[0], ".")
		if !hostnameRegex.MatchString(hostname) {
			return nil, fmt.Errorf("invalid nameserver hostname: %s", hostname)
		}

		var ips []string
		for _, ipStr := range fields[1:] {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP address %q for nameserver %s", ipStr, hostname)
			}
			ips = append(ips, ip.String())
		}

		result = append(result, parsedNS{Name: hostname, IPAddresses: ips})
	}
	return result, nil
}

func runDelegationUpdate(cmd *cobra.Command, args []string) error {
	domain := args[0]
	out := newPrinter()

	// Parse and validate
	entries, err := parseNSEntries(delegationNS)
	if err != nil {
		return err
	}

	if len(entries) < 2 {
		return fmt.Errorf("at least 2 nameservers required, got %d", len(entries))
	}

	// Display what we're doing
	var nsDisplay []string
	for _, e := range entries {
		if len(e.IPAddresses) > 0 {
			nsDisplay = append(nsDisplay, fmt.Sprintf("%s (%s)", e.Name, strings.Join(e.IPAddresses, ", ")))
		} else {
			nsDisplay = append(nsDisplay, e.Name)
		}
	}
	out.Info("Updating delegation for %s to: %s", domain, strings.Join(nsDisplay, "; "))

	// Pre-flight verification (uses hostnames only)
	var warnings []string
	if !noVerify {
		nsNames := make([]string, len(entries))
		for i, e := range entries {
			nsNames[i] = e.Name
		}

		out.Info("Verifying nameservers serve %s authoritatively...", domain)
		result, err := dnsverify.VerifyDelegation(domain, nsNames)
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

	nameservers := make([]api.Nameserver, len(entries))
	for i, e := range entries {
		nameservers[i] = api.Nameserver{Name: e.Name, IPAddresses: e.IPAddresses}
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
