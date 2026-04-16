package dns

import (
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const dnsTimeout = 5 * time.Second

// VerifyResult holds the outcome of a verification check.
type VerifyResult struct {
	Passed   bool
	Warnings []string
	Details  []string
}

// VerifyDNSKEYInZone queries the domain's authoritative nameservers for the DNSKEY RRset
// and checks that the provided key material is present.
func VerifyDNSKEYInZone(domain string, algorithm, flags, protocol int, publicKey string) (*VerifyResult, error) {
	result := &VerifyResult{}
	fqdn := mdns.Fqdn(domain)

	// Find authoritative nameservers for the domain
	authNS, err := findAuthoritativeNS(fqdn)
	if err != nil {
		return nil, fmt.Errorf("finding authoritative nameservers for %s: %w", domain, err)
	}

	if len(authNS) == 0 {
		return nil, fmt.Errorf("no authoritative nameservers found for %s", domain)
	}

	// Normalize the public key for comparison (strip whitespace)
	wantKey := strings.ReplaceAll(publicKey, " ", "")
	// Validate it's proper base64
	if _, err := base64.StdEncoding.DecodeString(wantKey); err != nil {
		return nil, fmt.Errorf("invalid base64 public key: %w", err)
	}

	// Query DNSKEY from authoritative NS
	var lastErr error
	for _, ns := range authNS {
		addrs, err := resolveHost(ns)
		if err != nil {
			lastErr = err
			continue
		}

		for _, addr := range addrs {
			msg := new(mdns.Msg)
			msg.SetQuestion(fqdn, mdns.TypeDNSKEY)
			msg.SetEdns0(4096, true) // DNSSEC OK

			client := &mdns.Client{Timeout: dnsTimeout}
			resp, _, err := client.Exchange(msg, net.JoinHostPort(addr, "53"))
			if err != nil {
				lastErr = err
				continue
			}

			for _, rr := range resp.Answer {
				dnskey, ok := rr.(*mdns.DNSKEY)
				if !ok {
					continue
				}

				gotKey := strings.ReplaceAll(dnskey.PublicKey, " ", "")
				if dnskey.Algorithm == uint8(algorithm) &&
					dnskey.Flags == uint16(flags) &&
					dnskey.Protocol == uint8(protocol) &&
					gotKey == wantKey {
					result.Passed = true
					result.Details = append(result.Details,
						fmt.Sprintf("DNSKEY found on %s (%s): algorithm=%d flags=%d",
							ns, addr, algorithm, flags))
					return result, nil
				}
			}

			// Key not in the answer from this server
			result.Details = append(result.Details,
				fmt.Sprintf("DNSKEY not found on %s (%s), %d keys returned",
					ns, addr, len(filterDNSKEY(resp.Answer))))
		}
	}

	if lastErr != nil && len(result.Details) == 0 {
		return nil, fmt.Errorf("failed to query DNSKEY records: %w", lastErr)
	}

	result.Passed = false
	return result, nil
}

// VerifyDelegation checks that each nameserver serves the zone authoritatively
// and that the in-zone NS records match the provided nameserver set.
// Returns warnings for IPv6 issues but fails on IPv4 failures or CNAMEs.
func VerifyDelegation(domain string, nameservers []string) (*VerifyResult, error) {
	result := &VerifyResult{Passed: true}
	fqdn := mdns.Fqdn(domain)

	// Build normalized set of expected NS names
	expectedNS := make(map[string]bool, len(nameservers))
	for _, ns := range nameservers {
		expectedNS[strings.ToLower(mdns.Fqdn(ns))] = true
	}

	for _, ns := range nameservers {
		nsFQDN := mdns.Fqdn(ns)

		// 1. CNAME check
		isCNAME, err := checkCNAME(nsFQDN)
		if err != nil {
			return nil, fmt.Errorf("checking CNAME for %s: %w", ns, err)
		}
		if isCNAME {
			return nil, fmt.Errorf("nameserver %s is a CNAME, which is not allowed for NS records", ns)
		}

		// 2. Resolve A and AAAA records
		ipv4Addrs, err := resolveA(nsFQDN)
		if err != nil {
			return nil, fmt.Errorf("resolving A records for %s: %w", ns, err)
		}
		if len(ipv4Addrs) == 0 {
			return nil, fmt.Errorf("nameserver %s has no A records", ns)
		}

		ipv6Addrs, err := resolveAAAA(nsFQDN)
		if err != nil {
			// Not an error, just no AAAA
			ipv6Addrs = nil
		}
		if len(ipv6Addrs) == 0 {
			result.Warnings = append(result.Warnings,
				fmt.Sprintf("nameserver %s has no AAAA records", ns))
		}

		// 3. Check all IPv4 addresses
		for _, addr := range ipv4Addrs {
			err := checkAuthoritative(fqdn, addr)
			if err != nil {
				result.Passed = false
				result.Details = append(result.Details,
					fmt.Sprintf("FAIL %s (%s): %v", ns, addr, err))
			} else {
				result.Details = append(result.Details,
					fmt.Sprintf("OK   %s (%s): authoritative for %s", ns, addr, domain))
			}
		}

		// 4. Check all IPv6 addresses (warn-only on failure)
		for _, addr := range ipv6Addrs {
			err := checkAuthoritative(fqdn, addr)
			if err != nil {
				result.Warnings = append(result.Warnings,
					fmt.Sprintf("nameserver %s IPv6 [%s] failed: %v", ns, addr, err))
			} else {
				result.Details = append(result.Details,
					fmt.Sprintf("OK   %s ([%s]): authoritative for %s", ns, addr, domain))
			}
		}
	}

	// 5. Verify in-zone NS records match the command-line set
	inZoneNS, queryNS, err := getInZoneNS(fqdn, nameservers)
	if err != nil {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("could not query in-zone NS records: %v", err))
	} else {
		inZoneSet := make(map[string]bool, len(inZoneNS))
		for _, ns := range inZoneNS {
			inZoneSet[strings.ToLower(ns)] = true
		}

		// Check for NS in zone but not on command line
		for ns := range inZoneSet {
			if !expectedNS[ns] {
				result.Passed = false
				result.Details = append(result.Details,
					fmt.Sprintf("FAIL in-zone NS %s (from %s) not in command-line NS set", ns, queryNS))
			}
		}

		// Check for NS on command line but not in zone
		for ns := range expectedNS {
			if !inZoneSet[ns] {
				result.Passed = false
				result.Details = append(result.Details,
					fmt.Sprintf("FAIL command-line NS %s not found in zone NS records (from %s)", ns, queryNS))
			}
		}

		if len(inZoneSet) > 0 && setsEqual(expectedNS, inZoneSet) {
			result.Details = append(result.Details,
				fmt.Sprintf("OK   in-zone NS records match command-line NS set (%d nameservers)", len(inZoneSet)))
		}
	}

	return result, nil
}

// getInZoneNS queries the NS RRset for a zone from one of the provided nameservers.
// Returns the list of NS names and which server was queried.
func getInZoneNS(fqdn string, nameservers []string) ([]string, string, error) {
	for _, ns := range nameservers {
		addrs, err := resolveHost(ns)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			msg := new(mdns.Msg)
			msg.SetQuestion(fqdn, mdns.TypeNS)

			client := &mdns.Client{Timeout: dnsTimeout}
			resp, _, err := client.Exchange(msg, net.JoinHostPort(addr, "53"))
			if err != nil {
				continue
			}

			var nsList []string
			for _, rr := range resp.Answer {
				if nsRR, ok := rr.(*mdns.NS); ok {
					nsList = append(nsList, strings.ToLower(nsRR.Ns))
				}
			}
			if len(nsList) > 0 {
				return nsList, fmt.Sprintf("%s (%s)", ns, addr), nil
			}
		}
	}
	return nil, "", fmt.Errorf("no nameserver returned NS records for %s", fqdn)
}

func setsEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// GetDSTTL queries the parent zone for DS records and returns the TTL.
func GetDSTTL(domain string) (uint32, error) {
	fqdn := mdns.Fqdn(domain)
	parent := parentZone(fqdn)

	// Find parent zone NS
	parentNS, err := findAuthoritativeNS(parent)
	if err != nil {
		return 0, fmt.Errorf("finding parent zone nameservers: %w", err)
	}

	for _, ns := range parentNS {
		addrs, err := resolveHost(ns)
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			msg := new(mdns.Msg)
			msg.SetQuestion(fqdn, mdns.TypeDS)
			msg.SetEdns0(4096, true)

			client := &mdns.Client{Timeout: dnsTimeout}
			resp, _, err := client.Exchange(msg, net.JoinHostPort(addr, "53"))
			if err != nil {
				continue
			}

			for _, rr := range resp.Answer {
				if ds, ok := rr.(*mdns.DS); ok {
					return ds.Hdr.Ttl, nil
				}
			}
		}
	}

	return 0, fmt.Errorf("no DS records found for %s in parent zone", domain)
}

// checkAuthoritative sends a SOA query to the given IP and checks the AA flag.
func checkAuthoritative(fqdn, addr string) error {
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, mdns.TypeSOA)

	client := &mdns.Client{Timeout: dnsTimeout}
	resp, _, err := client.Exchange(msg, net.JoinHostPort(addr, "53"))
	if err != nil {
		return fmt.Errorf("query failed: %w", err)
	}

	if !resp.Authoritative {
		return fmt.Errorf("response is not authoritative (AA flag not set)")
	}

	// Check that SOA is for the correct zone
	for _, rr := range resp.Answer {
		if soa, ok := rr.(*mdns.SOA); ok {
			if soa.Hdr.Name == fqdn {
				return nil
			}
		}
	}

	return fmt.Errorf("no SOA record for %s in authoritative answer", fqdn)
}

// checkCNAME checks if a hostname is a CNAME.
func checkCNAME(fqdn string) (bool, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, mdns.TypeCNAME)

	client := &mdns.Client{Timeout: dnsTimeout}
	resp, _, err := client.Exchange(msg, net.JoinHostPort(getSystemResolver(), "53"))
	if err != nil {
		return false, err
	}

	for _, rr := range resp.Answer {
		if _, ok := rr.(*mdns.CNAME); ok {
			return true, nil
		}
	}
	return false, nil
}

// resolveA returns all IPv4 addresses for a hostname.
func resolveA(fqdn string) ([]string, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, mdns.TypeA)

	client := &mdns.Client{Timeout: dnsTimeout}
	resp, _, err := client.Exchange(msg, net.JoinHostPort(getSystemResolver(), "53"))
	if err != nil {
		return nil, err
	}

	var addrs []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*mdns.A); ok {
			addrs = append(addrs, a.A.String())
		}
	}
	return addrs, nil
}

// resolveAAAA returns all IPv6 addresses for a hostname.
func resolveAAAA(fqdn string) ([]string, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, mdns.TypeAAAA)

	client := &mdns.Client{Timeout: dnsTimeout}
	resp, _, err := client.Exchange(msg, net.JoinHostPort(getSystemResolver(), "53"))
	if err != nil {
		return nil, err
	}

	var addrs []string
	for _, rr := range resp.Answer {
		if aaaa, ok := rr.(*mdns.AAAA); ok {
			addrs = append(addrs, aaaa.AAAA.String())
		}
	}
	return addrs, nil
}

// resolveHost returns all A and AAAA addresses for a hostname.
func resolveHost(hostname string) ([]string, error) {
	fqdn := mdns.Fqdn(hostname)
	var addrs []string

	if a, err := resolveA(fqdn); err == nil {
		addrs = append(addrs, a...)
	}
	if aaaa, err := resolveAAAA(fqdn); err == nil {
		addrs = append(addrs, aaaa...)
	}

	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", hostname)
	}
	return addrs, nil
}

// findAuthoritativeNS finds the authoritative nameservers for a zone.
func findAuthoritativeNS(fqdn string) ([]string, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, mdns.TypeNS)

	client := &mdns.Client{Timeout: dnsTimeout}
	resp, _, err := client.Exchange(msg, net.JoinHostPort(getSystemResolver(), "53"))
	if err != nil {
		return nil, err
	}

	var nsList []string
	for _, rr := range resp.Answer {
		if ns, ok := rr.(*mdns.NS); ok {
			nsList = append(nsList, ns.Ns)
		}
	}

	// Also check authority section (for delegations)
	if len(nsList) == 0 {
		for _, rr := range resp.Ns {
			if ns, ok := rr.(*mdns.NS); ok {
				nsList = append(nsList, ns.Ns)
			}
		}
	}

	return nsList, nil
}

// parentZone returns the parent zone of a FQDN.
func parentZone(fqdn string) string {
	labels := mdns.SplitDomainName(fqdn)
	if len(labels) <= 1 {
		return "."
	}
	return mdns.Fqdn(strings.Join(labels[1:], "."))
}

// filterDNSKEY filters DNSKEY records from a list of RRs.
func filterDNSKEY(rrs []mdns.RR) []*mdns.DNSKEY {
	var keys []*mdns.DNSKEY
	for _, rr := range rrs {
		if key, ok := rr.(*mdns.DNSKEY); ok {
			keys = append(keys, key)
		}
	}
	return keys
}

// getSystemResolver returns a reasonable DNS resolver address.
func getSystemResolver() string {
	// Try to read from resolv.conf
	config, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
	if err == nil && len(config.Servers) > 0 {
		return config.Servers[0]
	}
	return "8.8.8.8"
}
