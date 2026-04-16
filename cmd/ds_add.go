package cmd

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/ionos-core/autodns-cli/internal/api"
	dnsverify "github.com/ionos-core/autodns-cli/internal/dns"
	"github.com/ionos-core/autodns-cli/internal/output"
	"github.com/spf13/cobra"
)

var (
	dsAddAlgorithm int
	dsAddFlags     int
	dsAddProtocol  int
	dsAddPublicKey string
)

// validAlgorithms contains the known DNSSEC algorithm numbers.
var validAlgorithms = map[int]string{
	3:  "DSA/SHA1",
	5:  "RSA/SHA-1",
	6:  "DSA-NSEC3-SHA1",
	7:  "RSASHA1-NSEC3-SHA1",
	8:  "RSA/SHA-256",
	10: "RSA/SHA-512",
	12: "GOST R 34.10-2001",
	13: "ECDSA Curve P-256 with SHA-256",
	14: "ECDSA Curve P-384 with SHA-384",
	15: "Ed25519",
	16: "Ed448",
}

var dsAddCmd = &cobra.Command{
	Use:   "add <domain>",
	Short: "Add DNSKEY material for DNSSEC delegation signing",
	Long: `Add DNSKEY material to a domain's DNSSEC configuration at the registry.
Supports key rollover: existing keys are preserved when adding a new one.

By default, verifies that the zone is already signed with the provided key
material before uploading to the registry. Use --no-verify to skip.`,
	Args: cobra.ExactArgs(1),
	RunE: runDSAdd,
}

func init() {
	dsAddCmd.Flags().IntVar(&dsAddAlgorithm, "algorithm", 0, "DNSSEC algorithm number (e.g., 13 for ECDSAP256SHA256)")
	dsAddCmd.Flags().IntVar(&dsAddFlags, "flags", 0, "DNSKEY flags (256=ZSK, 257=KSK)")
	dsAddCmd.Flags().IntVar(&dsAddProtocol, "protocol", 3, "DNSKEY protocol (must be 3)")
	dsAddCmd.Flags().StringVar(&dsAddPublicKey, "public-key", "", "base64-encoded public key")

	dsAddCmd.MarkFlagRequired("algorithm")
	dsAddCmd.MarkFlagRequired("flags")
	dsAddCmd.MarkFlagRequired("public-key")

	dsCmd.AddCommand(dsAddCmd)
}

func runDSAdd(cmd *cobra.Command, args []string) error {
	domain := args[0]
	out := newPrinter()

	// Input validation
	if err := validateDSInput(dsAddAlgorithm, dsAddFlags, dsAddProtocol, dsAddPublicKey); err != nil {
		return err
	}

	out.Info("Adding DNSKEY material for %s (algorithm=%d, flags=%d)", domain, dsAddAlgorithm, dsAddFlags)

	// Pre-flight: verify the zone is signed with this key
	if !noVerify {
		out.Info("Verifying zone is signed with the provided key material...")
		result, err := dnsverify.VerifyDNSKEYInZone(domain, dsAddAlgorithm, dsAddFlags, dsAddProtocol, dsAddPublicKey)
		if err != nil {
			return fmt.Errorf("pre-flight verification failed: %w", err)
		}
		for _, d := range result.Details {
			out.Info("  %s", d)
		}
		if !result.Passed {
			return fmt.Errorf("zone %s is not signed with the provided key material; cannot upload DS safely", domain)
		}
		out.Success("Zone is signed with the provided key material")
	}

	// API calls
	client, err := newAPIClient()
	if err != nil {
		return err
	}

	// Fetch current DNSSEC data to preserve existing keys
	out.Info("Fetching current DNSSEC configuration...")
	domainInfo, err := client.GetDomain(domain)
	if err != nil {
		return fmt.Errorf("fetching domain info: %w", err)
	}

	newKey := api.DNSSecData{
		Algorithm: dsAddAlgorithm,
		Flags:     dsAddFlags,
		Protocol:  dsAddProtocol,
		PublicKey: dsAddPublicKey,
	}

	// Check if key already exists
	for _, existing := range domainInfo.DNSSecData {
		if keysEqual(existing, newKey) {
			out.Info("Key material already present in domain configuration")
			out.Result(output.JSONResult{
				Success: true,
				Domain:  domain,
				Action:  "ds_add",
				Message: "key material already present",
			})
			return nil
		}
	}

	// Append new key to existing
	keys := append(domainInfo.DNSSecData, newKey)
	isRollover := len(domainInfo.DNSSecData) > 0

	out.Info("Uploading DNSSEC key material (%d total keys)...", len(keys))
	resp, err := client.UpdateDNSSEC(domain, keys)
	if err != nil {
		return fmt.Errorf("updating DNSSEC: %w", err)
	}

	out.Success("DNSSEC update submitted (status: %s, job: %s, stid: %s)", resp.Status.Type, resp.Object.Value, resp.HeaderSTID)

	// Rollover information
	var rolloverInfo *output.RolloverInfo
	if isRollover {
		rolloverInfo = &output.RolloverInfo{IsRollover: true}
		ttl, err := dnsverify.GetDSTTL(domain)
		if err != nil {
			out.Warn("Could not determine existing DS TTL: %v", err)
			out.Info("Key rollover in progress. Wait for the old DS TTL to expire before removing old key material.")
			rolloverInfo.Message = "key rollover in progress; could not determine DS TTL"
		} else {
			rolloverInfo.ExistingDSTTL = ttl
			rolloverInfo.WaitSeconds = ttl
			out.Info("Key rollover in progress. Existing DS TTL is %ds.", ttl)
			out.Info("Wait at least %ds before removing the old key material.", ttl)
			rolloverInfo.Message = fmt.Sprintf("wait at least %ds before removing old key material", ttl)
		}

		out.Info("Existing keys still active:")
		for _, k := range domainInfo.DNSSecData {
			out.Info("  algorithm=%d flags=%d", k.Algorithm, k.Flags)
		}
	}

	out.Result(output.JSONResult{
		Success:      true,
		Domain:       domain,
		Action:       "ds_add",
		Message:      fmt.Sprintf("DNSSEC update submitted, job %s", resp.Object.Value),
		APIResponse:  resp,
		RolloverInfo: rolloverInfo,
	})

	return nil
}

func validateDSInput(algorithm, flags, protocol int, publicKey string) error {
	if _, ok := validAlgorithms[algorithm]; !ok {
		valid := make([]string, 0, len(validAlgorithms))
		for k, v := range validAlgorithms {
			valid = append(valid, fmt.Sprintf("%d (%s)", k, v))
		}
		return fmt.Errorf("invalid algorithm %d; valid algorithms: %s", algorithm, strings.Join(valid, ", "))
	}

	if flags != 256 && flags != 257 {
		return fmt.Errorf("invalid flags %d; must be 256 (ZSK) or 257 (KSK)", flags)
	}

	if protocol != 3 {
		return fmt.Errorf("invalid protocol %d; must be 3", protocol)
	}

	key := strings.ReplaceAll(publicKey, " ", "")
	if _, err := base64.StdEncoding.DecodeString(key); err != nil {
		return fmt.Errorf("invalid public key: not valid base64: %w", err)
	}

	return nil
}

func keysEqual(a, b api.DNSSecData) bool {
	return a.Algorithm == b.Algorithm &&
		a.Flags == b.Flags &&
		a.Protocol == b.Protocol &&
		strings.ReplaceAll(a.PublicKey, " ", "") == strings.ReplaceAll(b.PublicKey, " ", "")
}
