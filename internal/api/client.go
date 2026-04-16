package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"os"
	"time"
)

// Client is the AutoDNS API client.
type Client struct {
	BaseURL    string
	Username   string
	Password   string
	Context    int
	Debug      bool
	HTTPClient *http.Client
}

// NewClient creates a new AutoDNS API client.
func NewClient(baseURL, username, password string, context int) *Client {
	return &Client{
		BaseURL:  baseURL,
		Username: username,
		Password: password,
		Context:  context,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) doRequest(method, path string, body any) ([]byte, string, error) {
	var reqBody io.Reader
	var reqData []byte
	if body != nil {
		var err error
		reqData, err = json.Marshal(body)
		if err != nil {
			return nil, "", fmt.Errorf("marshaling request: %w", err)
		}
		reqBody = bytes.NewReader(reqData)
	}

	url := c.BaseURL + path
	req, err := http.NewRequest(method, url, reqBody)
	if err != nil {
		return nil, "", fmt.Errorf("creating request: %w", err)
	}

	auth := base64.StdEncoding.EncodeToString([]byte(c.Username + ":" + c.Password))
	req.Header.Set("Authorization", "Basic "+auth)
	req.Header.Set("X-Domainrobot-Context", fmt.Sprintf("%d", c.Context))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	if c.Debug {
		dump, err := httputil.DumpRequestOut(req, false)
		if err == nil {
			fmt.Fprintf(os.Stderr, "--- REQUEST ---\n%s", dump)
		}
		if len(reqData) > 0 {
			var pretty bytes.Buffer
			if json.Indent(&pretty, reqData, "", "  ") == nil {
				fmt.Fprintf(os.Stderr, "%s\n", pretty.String())
			} else {
				fmt.Fprintf(os.Stderr, "%s\n", reqData)
			}
		}
		fmt.Fprintln(os.Stderr)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	stid := resp.Header.Get("X-Domainrobot-Stid")

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, stid, fmt.Errorf("reading response: %w", err)
	}

	if c.Debug {
		dump, err := httputil.DumpResponse(resp, false)
		if err == nil {
			fmt.Fprintf(os.Stderr, "--- RESPONSE ---\n%s", dump)
		}
		var pretty bytes.Buffer
		if json.Indent(&pretty, respBody, "", "  ") == nil {
			fmt.Fprintf(os.Stderr, "%s\n", pretty.String())
		} else {
			fmt.Fprintf(os.Stderr, "%s\n", respBody)
		}
		fmt.Fprintln(os.Stderr)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiResp JobResponse
		if json.Unmarshal(respBody, &apiResp) == nil && apiResp.Status.Text != "" {
			return nil, stid, fmt.Errorf("API error %s: %s (status code %d, stid %s)", apiResp.Status.Code, apiResp.Status.Text, resp.StatusCode, stid)
		}
		return nil, stid, fmt.Errorf("API request failed with status %d: %s", resp.StatusCode, string(respBody))
	}

	return respBody, stid, nil
}
