package lease

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// ExchangeHTTPContext sends a protocol request to a remote Haligward Lease server.
func ExchangeHTTPContext(ctx context.Context, baseURL, bearerToken string, request WireRequest) (Response, string) {
	// Never duplicate bearer credentials into the JSON body on HTTP; use Authorization header only.
	wire := request
	wire.AuthToken = ""
	encoded, err := json.Marshal(wire)
	requestID := responseRequestID(wire)
	if err != nil || len(encoded) > maxFrameBytes {
		return response(wire.Op, requestID, "error", "invalid_request", emptyData()), "invalid_request"
	}
	targetURL := strings.TrimRight(baseURL, "/") + "/v1/rpc"
	body := &trackedBody{Reader: bytes.NewReader(encoded)}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, body)
	if err != nil {
		return response(wire.Op, requestID, "error", "invalid_request", emptyData()), "invalid_request"
	}
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	// Leave client.Timeout unset so blocking waits up to 4h stay open; bound dial latency instead.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	client := &http.Client{Transport: transport}
	defer transport.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return interrupted(wire, requestID, int(body.consumed.Load())), "client_interrupted"
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) && errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return response(wire.Op, requestID, "error", "daemon_unavailable", emptyData()), "daemon_unavailable"
		}
		if body.consumed.Load() == 0 {
			return response(wire.Op, requestID, "error", "daemon_unavailable", emptyData()), "daemon_unavailable"
		}
		return response(wire.Op, requestID, "error", "result_unknown", emptyData()), "result_unknown"
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxFrameBytes+1))
	if err != nil || len(payload) > maxFrameBytes {
		return response(wire.Op, requestID, "error", "result_unknown", emptyData()), "result_unknown"
	}
	var result Response
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil || result.Version != 1 || result.Type != "response" || result.Data == nil || !validWireIntegers(result.Data) {
		return response(wire.Op, requestID, "error", "result_unknown", emptyData()), "result_unknown"
	}
	opMatch := result.Op == wire.Op || (result.State == "error" && result.Op == "protocol" && result.Code != "")
	if !opMatch {
		return response(wire.Op, requestID, "error", "result_unknown", emptyData()), "result_unknown"
	}
	if requestID != "" && result.RequestID != "" && result.RequestID != requestID {
		return response(wire.Op, requestID, "error", "result_unknown", emptyData()), "result_unknown"
	}
	if requestID != "" && result.RequestID == "" && result.Op != "protocol" {
		return response(wire.Op, requestID, "error", "result_unknown", emptyData()), "result_unknown"
	}
	return result, ""
}

type trackedBody struct {
	io.Reader
	consumed atomic.Int64
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if n > 0 {
		b.consumed.Add(int64(n))
	}
	return n, err
}
