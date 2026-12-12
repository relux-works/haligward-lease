package lease

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errHTTPFrameTooLarge = errors.New("frame too large")
var errHTTPInvalidJSON = errors.New("invalid json")

func prepareTLS(config Config) (*tls.Config, error) {
	if (config.TLSCertFile == "") != (config.TLSKeyFile == "") {
		return nil, errInvalidRequest
	}
	if config.TLSClientCAFile != "" && config.TLSCertFile == "" {
		return nil, errInvalidRequest
	}
	if config.TLSCertFile == "" {
		return nil, nil
	}
	certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
	if err != nil {
		return nil, errInvalidRequest
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	if config.TLSClientCAFile != "" {
		pem, err := osReadFile(config.TLSClientCAFile)
		if err != nil {
			return nil, errInvalidRequest
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errInvalidRequest
		}
		tlsConfig.ClientCAs, tlsConfig.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return tlsConfig, nil
}

var osReadFile = func(path string) ([]byte, error) { return os.ReadFile(path) }

func (s *Server) HTTPAddr() string {
	if s.httpListener == nil {
		return ""
	}
	return s.httpListener.Addr().String()
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if s.handleSSORoute(w, r) {
		return
	}
	// Fail-closed authentication on every HTTP route except public discovery/auth routes (HL-ID-005 / HL-SSO-006).
	bearer, authErr := parseBearerToken(r.Header.Get("Authorization"))
	if authErr != nil {
		writeHTTPResponse(w, response("protocol", "", "error", "unauthenticated", emptyData()))
		return
	}
	if _, verifyErr := s.authenticateCaller(r.Context(), bearer); verifyErr != nil {
		if errors.Is(verifyErr, errForbidden) {
			writeHTTPResponse(w, response("protocol", "", "error", "forbidden", emptyData()))
			return
		}
		writeHTTPResponse(w, response("protocol", "", "error", "unauthenticated", emptyData()))
		return
	}

	if r.Method == http.MethodPost && r.URL.Path == "/v1/rpc" {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxFrameBytes+1))
		if err != nil {
			writeHTTPResponse(w, response("protocol", "", "error", "invalid_json", emptyData()))
			return
		}
		if len(body) > maxFrameBytes {
			writeHTTPResponse(w, response("protocol", "", "error", "frame_too_large", emptyData()))
			return
		}
		result, malformed := s.handleBytesWithAuth(r.Context(), body, uint32(s.ownerUID), bearer, true)
		if malformed {
			writeHTTPResponse(w, result)
			return
		}
		s.writeHTTPResult(w, r, result)
		return
	}
	request, err := httpWireRequest(r)
	if err != nil {
		if errors.Is(err, errHTTPFrameTooLarge) {
			writeHTTPResponse(w, response("protocol", "", "error", "frame_too_large", emptyData()))
			return
		}
		if errors.Is(err, errHTTPInvalidJSON) {
			writeHTTPResponse(w, response("protocol", "", "error", "invalid_json", emptyData()))
			return
		}
		writeHTTPResponse(w, response("protocol", "", "error", "invalid_request", emptyData()))
		return
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		writeHTTPResponse(w, response(request.Op, "", "error", "invalid_request", emptyData()))
		return
	}
	result, malformed := s.handleBytesWithAuth(r.Context(), encoded, uint32(s.ownerUID), bearer, true)
	if malformed {
		writeHTTPResponse(w, result)
		return
	}
	s.writeHTTPResult(w, r, result)
}

func (s *Server) writeHTTPResult(w http.ResponseWriter, r *http.Request, result Response) {
	if result.State == "queued" && (result.Op == "lease.acquire" || result.Op == "lease.wait") {
		sub, err := s.store.subscribeRequest(result.RequestID)
		if err != nil {
			writeHTTPResponse(w, response(result.Op, result.RequestID, "error", "result_unknown", emptyData()))
			return
		}
		defer sub.cancel()
		select {
		case event := <-sub.ch:
			writeHTTPResponse(w, terminalHTTPResponse(result.Op, result.RequestID, event))
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		}
		return
	}
	writeHTTPResponse(w, result)
}

func terminalHTTPResponse(op, requestID string, event TerminalEvent) Response {
	switch event.Name {
	case "lease.granted":
		var reqState string
		switch req := event.Data["request"].(type) {
		case *RequestRecord:
			if req != nil {
				reqState = req.State
			}
		case RequestRecord:
			reqState = req.State
		}
		switch reqState {
		case "leased":
			return response(op, requestID, "granted", "", event.Data)
		case "released":
			return response(op, requestID, "error", "lease_released", event.Data)
		case "expired":
			return response(op, requestID, "error", "lease_expired", event.Data)
		case "evicted":
			return response(op, requestID, "error", "lease_evicted", event.Data)
		}
	case "request.timed_out":
		return response(op, requestID, "error", "request_timed_out", event.Data)
	case "request.cancelled":
		return response(op, requestID, "error", "request_cancelled", event.Data)
	}
	return response(op, requestID, "error", "result_unknown", emptyData())
}

func httpWireRequest(r *http.Request) (WireRequest, error) {
	request := WireRequest{Version: 1, Type: "request", Data: map[string]json.RawMessage{}}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	query := r.URL.Query()
	setData := func(values map[string]json.RawMessage) { request.Data = values }
	setString := func(key, value string) {
		raw, _ := json.Marshal(value)
		request.Data.(map[string]json.RawMessage)[key] = raw
	}
	setInteger := func(key string, value int64) {
		raw, _ := json.Marshal(value)
		request.Data.(map[string]json.RawMessage)[key] = raw
	}
	readBody := func(allowEmpty bool) error {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxFrameBytes+1))
		if err != nil {
			return errHTTPInvalidJSON
		}
		if len(body) > maxFrameBytes {
			return errHTTPFrameTooLarge
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			if allowEmpty {
				return nil
			}
			return errHTTPInvalidJSON
		}
		if !utf8.Valid(body) || !jsonObjectKeysUnique(body) {
			return errHTTPInvalidJSON
		}
		var values map[string]json.RawMessage
		if err := json.Unmarshal(body, &values); err != nil || values == nil {
			return errHTTPInvalidJSON
		}
		setData(values)
		return nil
	}
	if len(parts) == 2 && parts[0] == "v1" {
		if r.Method == http.MethodGet {
			switch parts[1] {
			case "status":
				request.Op = "service.status"
			case "queues":
				request.Op = "queue.status"
				tag, hasTag := query["tag"]
				class, hasClass := query["class"]
				if hasTag == hasClass {
					return request, errors.New("invalid query")
				}
				if hasTag {
					setString("tag", tag[0])
				} else {
					setString("class", class[0])
				}
			case "audit":
				request.Op = "audit.list"
				limit := int64(20)
				if v := query.Get("limit"); v != "" {
					n, e := strconv.ParseInt(v, 10, 64)
					if e != nil {
						return request, e
					}
					limit = n
				}
				setInteger("limit", limit)
				if v := query.Get("before_sequence"); v != "" {
					n, e := strconv.ParseInt(v, 10, 64)
					if e != nil {
						return request, e
					}
					setInteger("before_sequence", n)
				}
			case "evictions":
				request.Op = "eviction.list"
				if v := query.Get("lease_id"); v != "" {
					setString("lease_id", v)
				}
				limit := int64(20)
				if v := query.Get("limit"); v != "" {
					n, e := strconv.ParseInt(v, 10, 64)
					if e != nil {
						return request, e
					}
					limit = n
				}
				setInteger("limit", limit)
			default:
				return request, errors.New("route")
			}
		} else if parts[1] == "resources" && r.Method == http.MethodPost {
			request.Op = "resource.add"
			if err := readBody(false); err != nil {
				return request, err
			}
		} else {
			return request, errors.New("route")
		}
	} else if len(parts) == 3 && parts[0] == "v1" && parts[1] == "rbac" && parts[2] == "grants" {
		switch r.Method {
		case http.MethodGet:
			request.Op = "rbac.list"
			if v := query.Get("subject"); v != "" {
				setString("subject", v)
			}
			if v := query.Get("scope"); v != "" {
				setString("scope", v)
			}
		case http.MethodPost:
			request.Op = "rbac.grant"
			if err := readBody(false); err != nil {
				return request, err
			}
		case http.MethodDelete:
			request.Op = "rbac.revoke"
			if err := readBody(true); err != nil {
				return request, err
			}
			if v := query.Get("subject"); v != "" {
				mergeJSONData(request.Data, map[string]json.RawMessage{"subject": mustJSON(v)})
			}
			if v := query.Get("role"); v != "" {
				mergeJSONData(request.Data, map[string]json.RawMessage{"role": mustJSON(v)})
			}
			if v := query.Get("scope"); v != "" {
				mergeJSONData(request.Data, map[string]json.RawMessage{"scope": mustJSON(v)})
			}
		default:
			return request, errors.New("method")
		}
	} else if len(parts) == 3 && parts[0] == "v1" && parts[1] == "leases" && parts[2] == "acquire" && r.Method == http.MethodPost {
		request.Op = "lease.acquire"
		if err := readBody(false); err != nil {
			return request, err
		}
		dataMap := request.Data.(map[string]json.RawMessage)
		if rawReqID, ok := dataMap["request_id"]; ok {
			reqID, valid := jsonStringValue(rawReqID)
			if !valid {
				return request, errors.New("invalid request_id")
			}
			request.RequestID = reqID
			delete(dataMap, "request_id")
		} else if qID := query.Get("request_id"); qID != "" {
			request.RequestID = qID
		} else {
			newRequestID, err := newID()
			if err != nil {
				return request, err
			}
			request.RequestID = newRequestID
		}
	} else if len(parts) == 4 && parts[0] == "v1" && parts[1] == "leases" {
		if r.Method != http.MethodPost {
			return request, errors.New("method")
		}
		id := parts[2]
		if !leaseIDPattern.MatchString(id) {
			return request, errors.New("id")
		}
		switch parts[3] {
		case "renew":
			request.Op = "lease.renew"
			if err := readBody(false); err != nil {
				return request, err
			}
			mergeJSONData(request.Data, map[string]json.RawMessage{"lease_id": mustJSON(id)})
		case "release":
			request.Op = "lease.release"
			setString("lease_id", id)
		case "evict":
			request.Op = "lease.evict"
			if err := readBody(true); err != nil {
				return request, err
			}
			mergeJSONData(request.Data, map[string]json.RawMessage{"lease_id": mustJSON(id)})
		default:
			return request, errors.New("route")
		}
	} else if len(parts) == 3 && parts[0] == "v1" && parts[1] == "leases" && r.Method == http.MethodGet {
		if !leaseIDPattern.MatchString(parts[2]) {
			return request, errors.New("id")
		}
		request.Op = "lease.status"
		setString("lease_id", parts[2])
	} else if len(parts) == 3 && parts[0] == "v1" && parts[1] == "requests" && r.Method == http.MethodGet {
		if !requestIDPattern.MatchString(parts[2]) {
			return request, errors.New("id")
		}
		request.Op = "lease.status"
		setString("request_id", parts[2])
	} else if len(parts) == 4 && parts[0] == "v1" && parts[1] == "requests" {
		if r.Method != http.MethodPost {
			return request, errors.New("method")
		}
		if !requestIDPattern.MatchString(parts[2]) {
			return request, errors.New("id")
		}
		switch parts[3] {
		case "wait":
			request.Op = "lease.wait"
			request.RequestID = parts[2]
		case "cancel":
			request.Op = "lease.cancel"
			request.RequestID = parts[2]
		default:
			return request, errors.New("route")
		}
	} else if len(parts) == 4 && parts[0] == "v1" && parts[1] == "resources" {
		id := parts[2]
		if !validTagOrResourceID(id) {
			return request, errors.New("id")
		}
		if r.Method != http.MethodPost {
			return request, errors.New("method")
		}
		switch parts[3] {
		case "disable", "enable":
			request.Op = "resource." + parts[3]
			if err := readBody(true); err != nil {
				return request, err
			}
			mergeJSONData(request.Data, map[string]json.RawMessage{"resource_id": mustJSON(id)})
		case "recover":
			request.Op = "resource.recover"
			if err := readBody(false); err != nil {
				return request, err
			}
			mergeJSONData(request.Data, map[string]json.RawMessage{"resource_id": mustJSON(id)})
		default:
			return request, errors.New("route")
		}
	} else if len(parts) == 4 && parts[0] == "v1" && parts[1] == "pools" && parts[3] == "policy" && r.Method == http.MethodPost {
		if !validTagOrResourceID(parts[2]) {
			return request, errors.New("tag")
		}
		request.Op = "pool.configure"
		if err := readBody(false); err != nil {
			return request, err
		}
		mergeJSONData(request.Data, map[string]json.RawMessage{"tag": mustJSON(parts[2])})
	} else {
		return request, errors.New("route")
	}
	if request.RequestID == "" && isKeyOperation(request.Op) {
		request.RequestID = query.Get("request_id")
	}
	if request.Data == nil {
		request.Data = map[string]json.RawMessage{}
	}
	return request, nil
}

func mergeJSONData(target any, values map[string]json.RawMessage) {
	data := target.(map[string]json.RawMessage)
	for k, v := range values {
		data[k] = v
	}
}
func mustJSON(v string) json.RawMessage { b, _ := json.Marshal(v); return b }

func writeHTTPResponse(w http.ResponseWriter, responseValue Response) {
	writeHTTPJSON(w, httpStatus(responseValue.Code), responseValue)
}
func writeHTTPJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func httpStatus(code string) int {
	switch code {
	case "":
		return http.StatusOK
	case "frame_too_large":
		return http.StatusRequestEntityTooLarge
	case "unauthenticated":
		return http.StatusUnauthorized
	case "forbidden":
		return http.StatusForbidden
	case "unknown_tag", "unknown_resource", "unknown_lease", "unknown_request":
		return http.StatusNotFound
	case "request_id_conflict", "duplicate_resource_id", "pool_mode_mismatch", "invalid_transition", "request_not_cancellable", "no_wait_busy", "pool_disabled", "duration_exceeds_max", "wait_exceeds_max", "adapter_required", "queue_sequence_exhausted", "lease_released", "lease_expired", "lease_evicted", "request_timed_out", "request_cancelled":
		return http.StatusConflict
	case "daemon_unavailable", "clock_unavailable", "result_unknown", "storage_unavailable",
		"state_corrupt", "state_incompatible", "permissions_invalid", "unsafe_state_path",
		"socket_path_too_long", "instance_running", "socket_stale_uncertain":
		return http.StatusServiceUnavailable
	default:
		if strings.HasPrefix(code, "invalid_") || code == "unknown_operation" || code == "unsupported_version" {
			return http.StatusBadRequest
		}
		return http.StatusBadRequest
	}
}
