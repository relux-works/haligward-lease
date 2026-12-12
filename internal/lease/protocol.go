package lease

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/haligward-lease/internal/authstub"
)

var (
	tagIDPattern     = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	leaseIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	integerPattern   = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
)

// ValidTagOrResourceID reports whether v matches the wire grammar for tags and resource IDs.
func ValidTagOrResourceID(v string) bool {
	return validTagOrResourceID(v)
}

func validTagOrResourceID(v string) bool {
	return len(v) >= 1 && len(v) <= 128 && tagIDPattern.MatchString(v)
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func ValidRequesterID(value string) bool {
	if !utf8.ValidString(value) || len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func validJSONStringUnicode(raw []byte) bool {
	if !utf8.Valid(raw) || len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return false
	}
	for i := 1; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw)-1 {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		code, ok := hexCodeUnit(raw[i+1 : i+5])
		if !ok {
			return false
		}
		i += 4
		switch {
		case code >= 0xD800 && code <= 0xDBFF:
			if i+6 >= len(raw)-1 || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, ok := hexCodeUnit(raw[i+3 : i+7])
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return false
			}
			i += 6
		case code >= 0xDC00 && code <= 0xDFFF:
			return false
		}
	}
	return true
}

func hexCodeUnit(value []byte) (uint16, bool) {
	if len(value) != 4 {
		return 0, false
	}
	var code uint16
	for _, b := range value {
		code <<= 4
		switch {
		case b >= '0' && b <= '9':
			code |= uint16(b - '0')
		case b >= 'a' && b <= 'f':
			code |= uint16(b - 'a' + 10)
		case b >= 'A' && b <= 'F':
			code |= uint16(b - 'A' + 10)
		default:
			return 0, false
		}
	}
	return code, true
}

func jsonObjectKeysUnique(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	if err := scanObject(decoder); err != nil {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	return true
}

func scanObject(decoder *json.Decoder) error {
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return io.ErrUnexpectedEOF
		}
		if _, duplicate := seen[key]; duplicate {
			return io.ErrUnexpectedEOF
		}
		seen[key] = struct{}{}
		if err := scanValue(decoder); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func scanArray(decoder *json.Decoder) error {
	for decoder.More() {
		if err := scanValue(decoder); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim(']') {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func scanValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			return scanObject(decoder)
		case '[':
			return scanArray(decoder)
		default:
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func (s *Server) handleJSON(raw []byte) (Response, bool) {
	return s.handleAuthenticatedJSON(context.Background(), raw, "", false)
}

func (s *Server) handleAuthenticatedJSON(ctx context.Context, raw []byte, httpBearer string, isHTTP bool) (Response, bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return response("protocol", "", "error", "invalid_json", emptyData()), true
	}
	responseOp := "protocol"
	opName, hasOperationString := jsonStringValue(top["op"])
	if hasOperationString && knownOperation(opName) {
		responseOp = opName
	}
	responseID := earlyResponseID(top, opName)

	var authedCaller *authCaller
	if isHTTP {
		caller, err := s.authenticateCaller(ctx, httpBearer)
		if err != nil {
			code := "unauthenticated"
			if errors.Is(err, errForbidden) {
				code = "forbidden"
			}
			return response(responseOp, responseID, "error", code, emptyData()), false
		}
		authedCaller = &caller
	} else {
		rawAuth, hasAuth := top["auth_token"]
		if hasAuth {
			tokenStr, ok := jsonStringValue(rawAuth)
			if !ok || tokenStr == "" {
				return response(responseOp, responseID, "error", "unauthenticated", emptyData()), false
			}
			caller, err := s.authenticateCaller(ctx, tokenStr)
			if err != nil {
				code := "unauthenticated"
				if errors.Is(err, errForbidden) {
					code = "forbidden"
				}
				return response(responseOp, responseID, "error", code, emptyData()), false
			}
			authedCaller = &caller
		} else if s.config.RBACEnforce {
			return response(responseOp, responseID, "error", "unauthenticated", emptyData()), false
		}
	}

	var version int64
	if !parseIntField(top["version"], &version) {
		return response(responseOp, responseID, "error", "invalid_request", emptyData()), false
	}
	if version != 1 {
		return response(responseOp, responseID, "error", "unsupported_version", emptyData()), false
	}
	if len(top["op"]) == 0 || !hasOperationString {
		return response("protocol", "", "error", "invalid_request", emptyData()), false
	}
	if !knownOperation(opName) {
		return response("protocol", "", "error", "unknown_operation", emptyData()), false
	}
	requestID := ""
	if isKeyOperation(opName) {
		if len(top["request_id"]) == 0 {
			return response(opName, "", "error", "invalid_request", emptyData()), false
		}
		var validType bool
		requestID, validType = jsonStringValue(top["request_id"])
		if !validType {
			return response(opName, "", "error", "invalid_request", emptyData()), false
		}
		if requestIDPattern.MatchString(requestID) {
			responseID = requestID
		}
	} else if len(top["request_id"]) != 0 {
		return response(opName, "", "error", "invalid_request", emptyData()), false
	}
	allowedTopLevelKeys := []string{"version", "type", "op", "data", "auth_token"}
	allowedTopLevelKeys = append(allowedTopLevelKeys, optionalRequestKey(opName)...)
	if !onlyKeys(top, allowedTopLevelKeys...) || len(top["type"]) == 0 || len(top["data"]) == 0 {
		return response(opName, responseID, "error", "invalid_request", emptyData()), false
	}
	var messageType string
	if messageType, _ = jsonStringValue(top["type"]); messageType != "request" {
		return response(opName, responseID, "error", "invalid_request", emptyData()), false
	}
	var rawData map[string]json.RawMessage
	if err := json.Unmarshal(top["data"], &rawData); err != nil || rawData == nil {
		return response(opName, responseID, "error", "invalid_request", emptyData()), false
	}

	if authedCaller != nil {
		authed := &authedCaller.identity
		if opAcceptsRequesterID(opName) {
			if rawCaller, present := rawData["requester_id"]; present {
				caller, ok := jsonStringValue(rawCaller)
				if ok && caller != authed.Subject {
					return response(opName, responseID, "error", "forbidden", emptyData()), false
				}
			} else {
				rawData["requester_id"] = mustJSON(authed.Subject)
			}
		}
		if opName == "lease.acquire" {
			if len(rawData["notify_sanctuary_holder"]) == 0 && authed.Execution != "" && validHookNameOrClear(authed.Execution) {
				rawData["notify_sanctuary_holder"] = mustJSON(authed.Execution)
			}
			if len(rawData["notify_sanctuary_supervisor"]) == 0 && authed.Supervisor != "" && validHookNameOrClear(authed.Supervisor) {
				rawData["notify_sanctuary_supervisor"] = mustJSON(authed.Supervisor)
			}
		}
		allowed, authErrCode := s.authorizeCaller(*authedCaller, opName, requestID, rawData)
		if authErrCode != "" {
			return response(opName, responseID, "error", authErrCode, emptyData()), false
		}
		if !allowed {
			return response(opName, responseID, "error", "forbidden", emptyData()), false
		}
	}

	state, data, code, responseID, malformed := s.dispatch(opName, requestID, rawData)
	if malformed {
		return response(opName, responseID, "error", code, emptyData()), false
	}
	return response(opName, responseID, state, code, data), false
}

func opAcceptsRequesterID(op string) bool {
	switch op {
	case "lease.acquire", "lease.renew", "lease.evict",
		"resource.add", "resource.disable", "resource.enable", "resource.recover",
		"pool.configure", "rbac.grant", "rbac.revoke":
		return true
	default:
		return false
	}
}

func (s *Server) dispatch(op, requestID string, data map[string]json.RawMessage) (string, map[string]any, string, string, bool) {
	responseID := ""
	if isKeyOperation(op) && requestIDPattern.MatchString(requestID) {
		responseID = requestID
	}
	invalid := func(code string, includeID bool) (string, map[string]any, string, string, bool) {
		if !includeID {
			responseID = ""
		}
		return "error", emptyData(), code, responseID, false
	}
	if op == "lease.status" && len(data) == 1 && onlyKeys(data, "request_id") {
		lookupID, validType := jsonStringValue(data["request_id"])
		if !validType {
			return invalid("invalid_request", false)
		}
		if !requestIDPattern.MatchString(lookupID) {
			return invalid("invalid_request_id", false)
		}
		responseID = lookupID
		state, result, code := s.store.Status(lookupID, "")
		return state, result, code, responseID, false
	}
	if op == "lease.status" && len(data) == 1 && onlyKeys(data, "lease_id") {
		lookupID, validType := jsonStringValue(data["lease_id"])
		if !validType {
			return invalid("invalid_request", false)
		}
		if !leaseIDPattern.MatchString(lookupID) {
			return invalid("invalid_lease_id", false)
		}
		state, result, code := s.store.Status("", lookupID)
		return state, result, code, "", false
	}
	switch op {
	case "lease.acquire":
		if !hasOnlyRequiredOptional(data, []string{"tag", "duration_ns", "wait_mode"}, []string{"wait_timeout_ns", "requester_id", "notify_webhook", "notify_sanctuary_holder", "notify_sanctuary_supervisor", "notify_callback"}) {
			return invalid("invalid_request", true)
		}
		if len(data["requester_id"]) == 0 {
			return invalid("invalid_requester_id", true)
		}
		var input AcquireInput
		var validType bool
		if !validJSONStringUnicode(data["requester_id"]) {
			return invalid("invalid_requester_id", true)
		}
		input.RequesterID, validType = jsonStringValue(data["requester_id"])
		if !validType {
			return invalid("invalid_request", true)
		}
		if !ValidRequesterID(input.RequesterID) {
			return invalid("invalid_requester_id", true)
		}
		input.Tag, validType = jsonStringValue(data["tag"])
		if !validType {
			return invalid("invalid_request", true)
		}
		if !parseIntField(data["duration_ns"], &input.DurationNS) {
			return invalid("invalid_request", true)
		}
		input.WaitMode, validType = jsonStringValue(data["wait_mode"])
		if !validType {
			return invalid("invalid_request", true)
		}
		var waitTimeout int64
		waitTimeoutPresent := len(data["wait_timeout_ns"]) != 0
		if waitTimeoutPresent && !parseIntField(data["wait_timeout_ns"], &waitTimeout) {
			return invalid("invalid_request", true)
		}
		if !requestIDPattern.MatchString(requestID) {
			return invalid("invalid_request_id", false)
		}
		if !validTagOrResourceID(input.Tag) {
			return invalid("invalid_tag", true)
		}
		if input.DurationNS <= 0 {
			return invalid("invalid_duration", true)
		}
		if input.WaitMode != "wait" && input.WaitMode != "no_wait" {
			return invalid("invalid_wait_mode", true)
		}
		if input.WaitMode == "wait" {
			if !waitTimeoutPresent {
				return invalid("invalid_wait_timeout", true)
			}
			if waitTimeout <= 0 {
				return invalid("invalid_wait_timeout", true)
			}
			input.WaitTimeoutNS = &waitTimeout
		} else if waitTimeoutPresent {
			return invalid("invalid_wait_timeout", true)
		}
		input.RequestID = requestID
		for _, field := range []struct {
			name     string
			target   **string
			validate func(string) bool
		}{
			{"notify_webhook", &input.NotifyWebhook, validWebhookURL},
			{"notify_sanctuary_holder", &input.NotifySanctuaryHolder, func(v string) bool { return validHookNameOrClear(v) && v != "" }},
			{"notify_sanctuary_supervisor", &input.NotifySanctuarySupervisor, func(v string) bool { return validHookNameOrClear(v) && v != "" }},
			{"notify_callback", &input.NotifyCallback, func(v string) bool { return validHookNameOrClear(v) && v != "" }},
		} {
			if raw := data[field.name]; len(raw) != 0 {
				value, ok := jsonStringValue(raw)
				if !ok || !field.validate(value) {
					return invalid("invalid_request", true)
				}
				if field.name == "notify_callback" {
					if _, registered := s.config.Callbacks[value]; !registered {
						return invalid("invalid_request", true)
					}
				}
				*field.target = &value
			}
		}
		state, result, code := s.store.Acquire(input)
		return state, result, code, responseID, false
	case "resource.add":
		requesterID, validCaller := requestCallerID(data)
		if !validCaller {
			return invalid("invalid_requester_id", false)
		}
		if !hasOnlyRequiredOptional(data, []string{"tag", "resource_id", "mode", "requester_id"}, []string{"class"}) {
			return invalid("invalid_request", false)
		}
		var tag, id, mode, class string
		var validType bool
		tag, validType = jsonStringValue(data["tag"])
		if !validType {
			return invalid("invalid_request", false)
		}
		id, validType = jsonStringValue(data["resource_id"])
		if !validType {
			return invalid("invalid_request", false)
		}
		mode, validType = jsonStringValue(data["mode"])
		if !validType {
			return invalid("invalid_request", false)
		}
		if rawClass, present := data["class"]; present {
			class, validType = jsonStringValue(rawClass)
			if !validType || !ValidLeaseClass(class) {
				return invalid("invalid_request", false)
			}
		}
		if !validTagOrResourceID(tag) {
			return invalid("invalid_tag", false)
		}
		if !validTagOrResourceID(id) {
			return invalid("invalid_resource_id", false)
		}
		if mode != "manual" && mode != "command" {
			return invalid("invalid_pool_mode", false)
		}
		state, result, code := s.store.AddResourceWithClass(tag, class, id, mode, requesterID)
		return state, result, code, "", false
	case "resource.disable", "resource.enable":
		requesterID, validCaller := requestCallerID(data)
		if !validCaller {
			return invalid("invalid_requester_id", false)
		}
		if !onlyKeys(data, "resource_id", "requester_id") || len(data) != 2 {
			return invalid("invalid_request", false)
		}
		id, code := parseResourceID(data["resource_id"])
		if code != "" {
			return invalid(code, false)
		}
		state, result, code := s.store.SetResource(op, id, false, requesterID)
		return state, result, code, "", false
	case "resource.recover":
		requesterID, validCaller := requestCallerID(data)
		if !validCaller {
			return invalid("invalid_requester_id", false)
		}
		if !onlyKeys(data, "resource_id", "confirm_stopped", "requester_id") || len(data) != 3 {
			return invalid("invalid_request", false)
		}
		id, validType := jsonStringValue(data["resource_id"])
		if !validType {
			return invalid("invalid_request", false)
		}
		var confirm bool
		if !jsonBoolValue(data["confirm_stopped"], &confirm) {
			return invalid("invalid_request", false)
		}
		if !validTagOrResourceID(id) {
			return invalid("invalid_resource_id", false)
		}
		if !confirm {
			return invalid("invalid_request", false)
		}
		state, result, code := s.store.SetResource(op, id, true, requesterID)
		return state, result, code, "", false
	case "pool.configure":
		requesterID, validCaller := requestCallerID(data)
		if !validCaller {
			return invalid("invalid_requester_id", false)
		}
		allowed := []string{"requester_id", "tag", "max_lease_ns", "max_total_lease_ns", "max_wait_ns", "priority", "max_active", "default_webhook_url", "default_sanctuary_supervisor", "default_callback_name"}
		if !onlyKeys(data, allowed...) || len(data) < 2 {
			return invalid("invalid_request", false)
		}
		input := PoolPolicyInput{RequesterID: requesterID}
		var valid bool
		input.Tag, valid = jsonStringValue(data["tag"])
		if !valid || !validTagOrResourceID(input.Tag) {
			return invalid("invalid_tag", false)
		}
		for _, field := range []struct {
			name   string
			target **int64
		}{
			{"max_lease_ns", &input.MaxLeaseNS}, {"max_total_lease_ns", &input.MaxTotalLeaseNS}, {"max_wait_ns", &input.MaxWaitNS}, {"priority", &input.Priority},
		} {
			if raw := data[field.name]; len(raw) != 0 {
				value := int64(0)
				if !parseIntField(raw, &value) {
					return invalid("invalid_request", false)
				}
				*field.target = &value
			}
		}
		if raw, ok := data["max_active"]; ok {
			var value *int64
			if string(raw) != "null" {
				parsed := int64(0)
				if !parseIntField(raw, &parsed) || parsed <= 0 {
					return invalid("invalid_request", false)
				}
				value = &parsed
			}
			input.MaxActive = &value
		}
		for _, field := range []struct {
			name     string
			target   **string
			validate func(string) bool
		}{
			{"default_webhook_url", &input.DefaultWebhookURL, func(v string) bool { return v == "" || validWebhookURL(v) }},
			{"default_sanctuary_supervisor", &input.DefaultSanctuarySupervisor, validHookNameOrClear},
			{"default_callback_name", &input.DefaultCallbackName, validHookNameOrClear},
		} {
			if raw := data[field.name]; len(raw) != 0 {
				value, ok := jsonStringValue(raw)
				if !ok || !field.validate(value) {
					return invalid("invalid_request", false)
				}
				*field.target = &value
			}
		}
		state, result, code := s.store.ConfigurePool(input)
		return state, result, code, "", false
	case "lease.release":
		if !onlyKeys(data, "lease_id") || len(data) != 1 {
			return invalid("invalid_request", false)
		}
		id, validType := jsonStringValue(data["lease_id"])
		if !validType {
			return invalid("invalid_request", false)
		}
		if !leaseIDPattern.MatchString(id) {
			return invalid("invalid_lease_id", false)
		}
		state, result, code := s.store.Release(id)
		return state, result, code, "", false
	case "lease.renew":
		if !hasOnlyRequiredOptional(data, []string{"lease_id", "duration_ns"}, []string{"requester_id"}) {
			return invalid("invalid_request", false)
		}
		id, valid := jsonStringValue(data["lease_id"])
		var duration int64
		if !valid || !leaseIDPattern.MatchString(id) || !parseIntField(data["duration_ns"], &duration) || duration <= 0 {
			return invalid("invalid_request", false)
		}
		var requester *string
		if raw := data["requester_id"]; len(raw) != 0 {
			value, ok := jsonStringValue(raw)
			if !ok || !ValidRequesterID(value) {
				return invalid("invalid_requester_id", false)
			}
			requester = &value
		}
		state, result, code := s.store.Renew(id, duration, requester)
		return state, result, code, "", false
	case "lease.evict":
		if !hasOnlyRequiredOptional(data, []string{"lease_id", "requester_id"}, []string{"reason"}) {
			return invalid("invalid_request", false)
		}
		id, valid := jsonStringValue(data["lease_id"])
		requester, callerOK := requestCallerID(data)
		if !valid || !leaseIDPattern.MatchString(id) || !callerOK {
			return invalid("invalid_request", false)
		}
		reason := ""
		if raw := data["reason"]; len(raw) != 0 {
			var ok bool
			reason, ok = jsonStringValue(raw)
			if !ok || !validPrintableReason(reason) {
				return invalid("invalid_request", false)
			}
		}
		state, result, code := s.store.Evict(id, requester, reason)
		return state, result, code, "", false
	case "eviction.list":
		if !onlyKeys(data, "lease_id", "limit") || len(data) > 2 {
			return invalid("invalid_request", false)
		}
		leaseID := ""
		if raw := data["lease_id"]; len(raw) != 0 {
			var ok bool
			leaseID, ok = jsonStringValue(raw)
			if !ok || !leaseIDPattern.MatchString(leaseID) {
				return invalid("invalid_request", false)
			}
		}
		limit := int64(20)
		if raw := data["limit"]; len(raw) != 0 && (!parseIntField(raw, &limit) || limit < 1 || limit > 100) {
			return invalid("invalid_request", false)
		}
		result, code := s.store.EvictionList(leaseID, limit)
		state := "ok"
		if code != "" {
			state = "error"
		}
		return state, result, code, "", false
	case "service.status":
		if len(data) != 0 {
			return invalid("invalid_request", false)
		}
		result, code := s.store.ServiceStatus()
		state := "ok"
		if code != "" {
			state = "error"
		}
		return state, result, code, "", false
	case "queue.status":
		var result map[string]any
		var code string
		if len(data) == 1 && onlyKeys(data, "class") {
			class, validType := jsonStringValue(data["class"])
			if !validType || !ValidLeaseClass(class) {
				return invalid("invalid_request", false)
			}
			result, code = s.store.ClassQueueStatus(class)
		} else if len(data) == 1 && onlyKeys(data, "tag") {
			tag, validType := jsonStringValue(data["tag"])
			if !validType || !validTagOrResourceID(tag) {
				return invalid("invalid_request", false)
			}
			result, code = s.store.QueueStatus(tag)
		} else {
			return invalid("invalid_request", false)
		}
		state := "ok"
		if code != "" {
			state = "error"
		}
		return state, result, code, "", false
	case "audit.list":
		if !hasOnlyRequiredOptional(data, []string{"limit"}, []string{"before_sequence"}) {
			return invalid("invalid_request", false)
		}
		var limit int64
		if !parseIntField(data["limit"], &limit) || limit < 1 || limit > 100 {
			return invalid("invalid_request", false)
		}
		var before *int64
		if raw := data["before_sequence"]; len(raw) != 0 {
			var value int64
			if !parseIntField(raw, &value) || value <= 0 {
				return invalid("invalid_request", false)
			}
			before = &value
		}
		result, code := s.store.History(limit, before)
		state := "ok"
		if code != "" {
			state = "error"
		}
		return state, result, code, "", false
	case "lease.wait", "lease.cancel":
		if len(data) != 0 {
			return invalid("invalid_request", true)
		}
		if !requestIDPattern.MatchString(requestID) {
			return invalid("invalid_request_id", false)
		}
		if op == "lease.wait" {
			state, result, code := s.store.Wait(requestID)
			return state, result, code, responseID, false
		}
		state, result, code := s.store.Cancel(requestID)
		return state, result, code, responseID, false
	case "rbac.grant", "rbac.revoke":
		requesterID, validCaller := requestCallerID(data)
		if !validCaller {
			return invalid("invalid_requester_id", false)
		}
		if !onlyKeys(data, "subject", "role", "scope", "requester_id") || len(data) != 4 {
			return invalid("invalid_request", false)
		}
		subject, okSub := jsonStringValue(data["subject"])
		role, okRole := jsonStringValue(data["role"])
		scope, okScope := jsonStringValue(data["scope"])
		if !okSub || !okRole || !okScope || !authstub.ValidateSubjectPattern(subject) || !authstub.ValidateRole(authstub.Role(role)) || !authstub.ValidateScope(scope) {
			return invalid("invalid_request", false)
		}
		if op == "rbac.grant" {
			state, result, code := s.store.GrantRBAC(subject, role, scope, requesterID)
			return state, result, code, "", false
		}
		state, result, code := s.store.RevokeRBAC(subject, role, scope, requesterID)
		return state, result, code, "", false
	case "rbac.list":
		if !onlyKeys(data, "subject", "scope") || len(data) > 2 {
			return invalid("invalid_request", false)
		}
		subject, scope := "", ""
		if raw := data["subject"]; len(raw) != 0 {
			var ok bool
			subject, ok = jsonStringValue(raw)
			if !ok || !authstub.ValidateSubjectPattern(subject) {
				return invalid("invalid_request", false)
			}
		}
		if raw := data["scope"]; len(raw) != 0 {
			var ok bool
			scope, ok = jsonStringValue(raw)
			if !ok || !authstub.ValidateScope(scope) {
				return invalid("invalid_request", false)
			}
		}
		result, code := s.store.RBACList(subject, scope)
		state := "ok"
		if code != "" {
			state = "error"
		}
		return state, result, code, "", false
	case "lease.status":
		return invalid("invalid_request", false)
	default:
		return "error", emptyData(), "unknown_operation", "", false
	}
}

func knownOperation(op string) bool {
	switch op {
	case "lease.acquire", "lease.wait", "lease.cancel", "lease.release", "lease.renew", "lease.evict", "eviction.list", "lease.status", "resource.add", "resource.disable", "resource.enable", "resource.recover", "service.status", "queue.status", "audit.list", "pool.configure", "rbac.grant", "rbac.revoke", "rbac.list":
		return true
	default:
		return false
	}
}

func isKeyOperation(op string) bool {
	return op == "lease.acquire" || op == "lease.wait" || op == "lease.cancel"
}

func earlyResponseID(top map[string]json.RawMessage, op string) string {
	var rawID json.RawMessage
	switch {
	case isKeyOperation(op):
		rawID = top["request_id"]
	case op == "lease.status":
		if !onlyKeys(top, "version", "type", "op", "data", "auth_token") {
			return ""
		}
		messageType, validType := jsonStringValue(top["type"])
		if !validType || messageType != "request" {
			return ""
		}
		var data map[string]json.RawMessage
		if err := json.Unmarshal(top["data"], &data); err != nil || data == nil || len(data) != 1 || !onlyKeys(data, "request_id") {
			return ""
		}
		rawID = data["request_id"]
	default:
		return ""
	}
	candidate, validType := jsonStringValue(rawID)
	if validType && requestIDPattern.MatchString(candidate) {
		return candidate
	}
	return ""
}

func optionalRequestKey(op string) []string {
	if isKeyOperation(op) {
		return []string{"request_id"}
	}
	return nil
}

func onlyKeys(values map[string]json.RawMessage, required ...string) bool {
	want := make(map[string]struct{}, len(required))
	for _, key := range required {
		want[key] = struct{}{}
	}
	for key := range values {
		if _, exists := want[key]; !exists {
			return false
		}
	}
	return true
}

func hasOnlyRequiredOptional(values map[string]json.RawMessage, required, optional []string) bool {
	want := make(map[string]struct{}, len(required)+len(optional))
	for _, key := range append(append([]string{}, required...), optional...) {
		want[key] = struct{}{}
	}
	for _, key := range required {
		if len(values[key]) == 0 {
			return false
		}
	}
	for key := range values {
		if _, exists := want[key]; !exists {
			return false
		}
	}
	return true
}

func strictInt(raw json.RawMessage, target *int64) error {
	text := string(raw)
	if !integerPattern.MatchString(text) {
		return strconv.ErrSyntax
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return strconv.ErrRange
	}
	*target = value
	return nil
}

func jsonStringValue(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	return value, true
}

func jsonBoolValue(raw json.RawMessage, target *bool) bool {
	trimmed := bytes.TrimSpace(raw)
	if !bytes.Equal(trimmed, []byte("true")) && !bytes.Equal(trimmed, []byte("false")) {
		return false
	}
	return json.Unmarshal(trimmed, target) == nil
}

func parseIntField(raw json.RawMessage, target *int64) bool {
	trimmed := bytes.TrimSpace(raw)
	if !integerPattern.Match(trimmed) {
		return false
	}
	return strictInt(trimmed, target) == nil
}

func parseResourceID(raw json.RawMessage) (string, string) {
	id, validType := jsonStringValue(raw)
	if !validType {
		return "", "invalid_request"
	}
	if !validTagOrResourceID(id) {
		return "", "invalid_resource_id"
	}
	return id, ""
}

func requestCallerID(data map[string]json.RawMessage) (string, bool) {
	raw, exists := data["requester_id"]
	if !exists || !validJSONStringUnicode(raw) {
		return "", false
	}
	requesterID, validType := jsonStringValue(raw)
	return requesterID, validType && ValidRequesterID(requesterID)
}
