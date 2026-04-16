package api

import (
	"encoding/json"
	"fmt"
)

// GetDomain fetches the current domain state from the AutoDNS API.
func (c *Client) GetDomain(domain string) (*Domain, error) {
	data, _, err := c.doRequest("GET", fmt.Sprintf("/domain/%s", domain), nil)
	if err != nil {
		return nil, err
	}

	var resp DomainInfoResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing domain info response: %w", err)
	}

	if len(resp.Data) == 0 {
		return nil, fmt.Errorf("no domain data returned for %s", domain)
	}

	return &resp.Data[0], nil
}

// UpdateDNSSEC updates the DNSSEC key material for a domain.
func (c *Client) UpdateDNSSEC(domain string, keys []DNSSecData) (*JobResponse, error) {
	req := DNSSECUpdateRequest{DNSSecData: keys}

	data, stid, err := c.doRequest("PUT", fmt.Sprintf("/domain/%s/_dnssec", domain), req)
	if err != nil {
		return nil, err
	}

	var resp JobResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing DNSSEC update response: %w", err)
	}
	resp.HeaderSTID = stid

	return &resp, nil
}

// UpdateNameservers updates the nameserver delegation for a domain at the registry.
func (c *Client) UpdateNameservers(domain string, nameservers []Nameserver) (*JobResponse, error) {
	req := DomainUpdateRequest{NameServers: nameservers}

	data, stid, err := c.doRequest("PUT", fmt.Sprintf("/domain/%s", domain), req)
	if err != nil {
		return nil, err
	}

	var resp JobResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing nameserver update response: %w", err)
	}
	resp.HeaderSTID = stid

	return &resp, nil
}
