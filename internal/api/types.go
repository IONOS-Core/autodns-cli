package api

// DNSSecData represents DNSKEY material for the AutoDNS API.
type DNSSecData struct {
	Algorithm int    `json:"algorithm"`
	Flags     int    `json:"flags"`
	Protocol  int    `json:"protocol"`
	PublicKey string `json:"publicKey"`
}

// Nameserver represents a nameserver entry for the AutoDNS API.
type Nameserver struct {
	Name        string   `json:"name"`
	IPAddresses []string `json:"ipAddresses,omitempty"`
}

// Domain represents the domain object in the AutoDNS API.
type Domain struct {
	Name        string       `json:"name,omitempty"`
	DNSSecData  []DNSSecData `json:"dnssecData,omitempty"`
	NameServers []Nameserver `json:"nameServers,omitempty"`
}

// DomainUpdateRequest is sent for domain updates including nameserver changes.
type DomainUpdateRequest struct {
	NameServers []Nameserver `json:"nameServers"`
}

// DNSSECUpdateRequest is sent for DNSSEC key material updates.
type DNSSECUpdateRequest struct {
	DNSSecData []DNSSecData `json:"dnssecData"`
}

// Status represents the API response status.
type Status struct {
	Code string `json:"code"`
	Text string `json:"text"`
	Type string `json:"type"`
}

// ObjectInfo represents the object reference in an API response.
type ObjectInfo struct {
	Type    string `json:"type"`
	Value   string `json:"value"`
	Summary int    `json:"summary"`
}

// Message represents an API response message.
type Message struct {
	Text    string `json:"text"`
	Code    string `json:"code"`
	Type    string `json:"type"`
	Objects []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"objects,omitempty"`
}

// JobResponse represents the API response for domain update operations.
type JobResponse struct {
	STID     string     `json:"stid"`
	Status   Status     `json:"status"`
	Object   ObjectInfo `json:"object"`
	Messages []Message  `json:"messages"`
	// HeaderSTID is the X-Domainrobot-Stid from the HTTP response header.
	HeaderSTID string `json:"-"`
}

// DomainInfoResponse represents the API response for domain info queries.
type DomainInfoResponse struct {
	STID   string   `json:"stid"`
	Status Status   `json:"status"`
	Data   []Domain `json:"data"`
	// HeaderSTID is the X-Domainrobot-Stid from the HTTP response header.
	HeaderSTID string `json:"-"`
}
