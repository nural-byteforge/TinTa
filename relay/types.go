package main

// RelayRequest is the JSON payload sent by GAS to /relay.
// Single mode: populate m, u, h, b, ct, r.
// Batch mode: populate q; m/u/h/b/ct/r are ignored.
type RelayRequest struct {
	Key         string            `json:"k"`
	Version     int               `json:"v,omitempty"`
	RequestID   string            `json:"rid,omitempty"`
	Method      string            `json:"m,omitempty"`
	URL         string            `json:"u,omitempty"`
	Headers     map[string]string `json:"h,omitempty"`
	Body        string            `json:"b,omitempty"`
	ContentType string            `json:"ct,omitempty"`
	Follow      *bool             `json:"r,omitempty"`
	Batch       []BatchItem       `json:"q,omitempty"`
}

// BatchItem is one entry in a batch request.
type BatchItem struct {
	Method      string            `json:"m,omitempty"`
	URL         string            `json:"u,omitempty"`
	Headers     map[string]string `json:"h,omitempty"`
	Body        string            `json:"b,omitempty"`
	ContentType string            `json:"ct,omitempty"`
	Follow      *bool             `json:"r,omitempty"`
}

// RelayResponse is returned for a single request.
// On success: Status, Headers, Body are set. On error: Error is set.
type RelayResponse struct {
	Status  int               `json:"s,omitempty"`
	Headers map[string]string `json:"h,omitempty"`
	Body    string            `json:"b,omitempty"`
	Error   string            `json:"e,omitempty"`
}

// BatchResponse wraps multiple RelayResponse results.
type BatchResponse struct {
	Results []RelayResponse `json:"q"`
}
