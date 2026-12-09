#[cfg(test)]
mod wire_tests {
    use haligward_lease_core::CoreError;
    use haligward_lease_wire::*;

    #[test]
    fn grammars_match_spec001() {
        for ok in [
            "mac.go-test",
            "mac.go-test-manual",
            "mac.swift-test",
            "mac.jvm-build",
            "qa.device",
            "ci_runner-01",
            "a",
        ] {
            assert!(valid_tag_or_resource_id(ok), "expected valid: {ok}");
        }
        for bad in [
            "",
            "Mac Go Test",
            "../private",
            "https://host/path",
            "x;command",
            "a..b",
            "-a",
            "a-",
        ] {
            assert!(!valid_tag_or_resource_id(bad), "expected invalid: {bad}");
        }

        assert!(valid_request_id("req-01:a.b_c"));
        assert!(!valid_request_id(""));
        assert!(!valid_request_id("-req"));
        assert!(!valid_request_id("req/01"));

        assert!(valid_lease_id("00000000000000000000000000000001"));
        assert!(!valid_lease_id("0000000000000000000000000000000G"));
        assert!(!valid_lease_id("0123"));

        assert!(valid_uuid("12345678-1234-5678-9abc-def012345678"));
        assert!(!valid_uuid("12345678-1234-5678-9ABC-def012345678"));

        assert!(valid_tag_or_resource_id(&"a".repeat(129)));
        assert!(valid_webhook_url("https://hooks.example.test/evict"));
        assert!(!valid_webhook_url("http:example.com"));
        assert!(!valid_webhook_url("https://hooks.example.test\\evil"));
        assert!(!valid_webhook_url("ftp://hooks.example.test/evict"));
        assert!(!valid_webhook_url("https://hooks.example.test/\n"));
        assert!(!valid_webhook_url(""));

        assert!(valid_requester_id("alice-1 😀"));
        assert!(!valid_requester_id("\u{0378}"));
        assert!(!valid_requester_id("bad\u{200B}zwsp"));

        assert_eq!(parse_cli_duration("20m"), Ok(1_200_000_000_000));
        assert_eq!(parse_cli_duration("4h"), Ok(14_400_000_000_000));
        assert_eq!(parse_cli_duration("1500ms"), Ok(1_500_000_000));
        assert_eq!(parse_cli_duration("0s"), Err(CoreError::InvalidDuration));
        assert_eq!(parse_cli_duration("-5s"), Err(CoreError::InvalidDuration));
        assert_eq!(parse_cli_duration("1.5s"), Err(CoreError::InvalidDuration));
        assert_eq!(
            parse_cli_duration("99999999999999999h"),
            Err(CoreError::InvalidDuration)
        );
    }

    #[test]
    fn strict_json_rejects_dups_surrogates_oversize_and_floats() {
        assert_eq!(validate_strict_json_object(br#"{"a":1,"b":{"c":"ok"}}"#), Ok(()));
        assert_eq!(
            validate_strict_json_object(br#"{"a":1,"a":2}"#),
            Err(CoreError::InvalidJson)
        );
        assert_eq!(
            validate_strict_json_object(br#"{"a":{"x":1,"x":2}}"#),
            Err(CoreError::InvalidJson)
        );
        // Generic frame scanner matches Go's encoding/json (permits unpaired surrogates so
        // field-level validators return field-specific codes like invalid_requester_id).
        assert_eq!(
            validate_strict_json_object(br#"{"a":"\uD800"}"#),
            Ok(())
        );
        // Field-level strict JSON string validator rejects unpaired UTF-16 surrogates.
        assert!(!valid_json_string_unicode(r#""\uD800""#));
        assert!(!valid_json_string_unicode(r#""\uDC00""#));
        assert!(!valid_json_string_unicode(r#""\uD800\u0041""#));
        assert!(valid_json_string_unicode(r#""\uD83D\uDE00""#));
        assert_eq!(
            validate_strict_json_object(br#"{"a":"\uD83D\uDE00"}"#),
            Ok(())
        );
        // Deep nesting (> 65 arrays) within Go's 10,000 limit must succeed without stack overflow.
        let deep = format!(
            "{{\"a\":{}1{}}}",
            "[".repeat(120),
            "]".repeat(120)
        );
        assert_eq!(validate_strict_json_object(deep.as_bytes()), Ok(()));
        // Adversarial near-64 KiB string must complete in O(N) time (no quadratic UTF-8 rescan).
        let huge = format!("{{\"s\":\"{}\"}}", "a".repeat(65_000));
        let t0 = std::time::Instant::now();
        assert_eq!(validate_strict_json_object(huge.as_bytes()), Ok(()));
        assert!(t0.elapsed().as_millis() < 250, "strict JSON scan exceeded linear budget");
        assert_eq!(
            validate_strict_json_object(br#"{"a":1} {"b":2}"#),
            Err(CoreError::InvalidJson)
        );
        let big = vec![b' '; MAX_FRAME_BYTES + 1];
        assert_eq!(validate_strict_json_object(&big), Err(CoreError::FrameTooLarge));

        assert_eq!(parse_strict_i64("0"), Some(0));
        assert_eq!(parse_strict_i64("42"), Some(42));
        assert_eq!(parse_strict_i64("-7"), Some(-7));
        assert_eq!(parse_strict_i64("1.0"), None);
        assert_eq!(parse_strict_i64("1e3"), None);
        assert_eq!(parse_strict_i64("01"), None);
        assert_eq!(parse_strict_i64("\"1\""), None);
    }

    #[test]
    fn status_and_exit_tables_and_utc_format() {
        assert_eq!(http_status_for_code(""), 200);
        assert_eq!(http_status_for_code("unauthenticated"), 401);
        assert_eq!(http_status_for_code("forbidden"), 403);
        assert_eq!(http_status_for_code("unknown_tag"), 404);
        assert_eq!(http_status_for_code("no_wait_busy"), 409);
        assert_eq!(http_status_for_code("frame_too_large"), 413);
        assert_eq!(http_status_for_code("clock_unavailable"), 503);

        assert_eq!(cli_exit_status_for_code(""), 0);
        assert_eq!(cli_exit_status_for_code("invalid_json"), 2);
        assert_eq!(cli_exit_status_for_code("unknown_lease"), 3);
        assert_eq!(cli_exit_status_for_code("lease_evicted"), 4);
        assert_eq!(cli_exit_status_for_code("invalid_transition"), 5);
        assert_eq!(cli_exit_status_for_code("forbidden"), 6);
        assert_eq!(cli_exit_status_for_code("no_wait_busy"), 75);
        assert_eq!(cli_exit_status_for_code("clock_unavailable"), 69);
        assert_eq!(cli_exit_status_for_code("client_interrupted"), 130);

        assert_eq!(format_utc_nanos(0, 0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_utc_nanos(1_794_589_200, 123_456_789),
            "2026-11-13T17:00:00.123456789Z"
        );
    }

    #[test]
    fn core_error_as_str_exhaustive_wire_bijection() {
        use std::collections::BTreeSet;
        let all = [
            CoreError::InvalidJson,
            CoreError::FrameTooLarge,
            CoreError::UnsupportedVersion,
            CoreError::UnknownOperation,
            CoreError::InvalidRequest,
            CoreError::InvalidTag,
            CoreError::InvalidResourceId,
            CoreError::InvalidLeaseId,
            CoreError::InvalidRequestId,
            CoreError::InvalidRequesterId,
            CoreError::InvalidDuration,
            CoreError::InvalidWaitMode,
            CoreError::InvalidWaitTimeout,
            CoreError::InvalidPoolMode,
            CoreError::UnknownTag,
            CoreError::UnknownResource,
            CoreError::UnknownLease,
            CoreError::UnknownRequest,
            CoreError::RequestTimedOut,
            CoreError::RequestCancelled,
            CoreError::LeaseReleased,
            CoreError::LeaseExpired,
            CoreError::LeaseEvicted,
            CoreError::DurationExceedsMax,
            CoreError::WaitExceedsMax,
            CoreError::AdapterRequired,
            CoreError::PoolDisabled,
            CoreError::QueueSequenceExhausted,
            CoreError::RequestIdConflict,
            CoreError::DuplicateResourceId,
            CoreError::PoolModeMismatch,
            CoreError::InvalidTransition,
            CoreError::RequestNotCancellable,
            CoreError::NoWaitBusy,
            CoreError::Unauthenticated,
            CoreError::Forbidden,
            CoreError::DaemonUnavailable,
            CoreError::ClockUnavailable,
            CoreError::ResultUnknown,
            CoreError::StorageUnavailable,
            CoreError::StateCorrupt,
            CoreError::StateIncompatible,
            CoreError::PermissionsInvalid,
            CoreError::UnsafeStatePath,
            CoreError::SocketPathTooLong,
            CoreError::InstanceRunning,
            CoreError::SocketStaleUncertain,
            CoreError::ClientInterrupted,
        ];
        let mut seen = BTreeSet::new();
        for err in all {
            // Exhaustive match (zero wildcard) guarantees every new CoreError variant must be mapped here.
            let expected = match err {
                CoreError::InvalidJson => "invalid_json",
                CoreError::FrameTooLarge => "frame_too_large",
                CoreError::UnsupportedVersion => "unsupported_version",
                CoreError::UnknownOperation => "unknown_operation",
                CoreError::InvalidRequest => "invalid_request",
                CoreError::InvalidTag => "invalid_tag",
                CoreError::InvalidResourceId => "invalid_resource_id",
                CoreError::InvalidLeaseId => "invalid_lease_id",
                CoreError::InvalidRequestId => "invalid_request_id",
                CoreError::InvalidRequesterId => "invalid_requester_id",
                CoreError::InvalidDuration => "invalid_duration",
                CoreError::InvalidWaitMode => "invalid_wait_mode",
                CoreError::InvalidWaitTimeout => "invalid_wait_timeout",
                CoreError::InvalidPoolMode => "invalid_pool_mode",
                CoreError::UnknownTag => "unknown_tag",
                CoreError::UnknownResource => "unknown_resource",
                CoreError::UnknownLease => "unknown_lease",
                CoreError::UnknownRequest => "unknown_request",
                CoreError::RequestTimedOut => "request_timed_out",
                CoreError::RequestCancelled => "request_cancelled",
                CoreError::LeaseReleased => "lease_released",
                CoreError::LeaseExpired => "lease_expired",
                CoreError::LeaseEvicted => "lease_evicted",
                CoreError::DurationExceedsMax => "duration_exceeds_max",
                CoreError::WaitExceedsMax => "wait_exceeds_max",
                CoreError::AdapterRequired => "adapter_required",
                CoreError::PoolDisabled => "pool_disabled",
                CoreError::QueueSequenceExhausted => "queue_sequence_exhausted",
                CoreError::RequestIdConflict => "request_id_conflict",
                CoreError::DuplicateResourceId => "duplicate_resource_id",
                CoreError::PoolModeMismatch => "pool_mode_mismatch",
                CoreError::InvalidTransition => "invalid_transition",
                CoreError::RequestNotCancellable => "request_not_cancellable",
                CoreError::NoWaitBusy => "no_wait_busy",
                CoreError::Unauthenticated => "unauthenticated",
                CoreError::Forbidden => "forbidden",
                CoreError::DaemonUnavailable => "daemon_unavailable",
                CoreError::ClockUnavailable => "clock_unavailable",
                CoreError::ResultUnknown => "result_unknown",
                CoreError::StorageUnavailable => "storage_unavailable",
                CoreError::StateCorrupt => "state_corrupt",
                CoreError::StateIncompatible => "state_incompatible",
                CoreError::PermissionsInvalid => "permissions_invalid",
                CoreError::UnsafeStatePath => "unsafe_state_path",
                CoreError::SocketPathTooLong => "socket_path_too_long",
                CoreError::InstanceRunning => "instance_running",
                CoreError::SocketStaleUncertain => "socket_stale_uncertain",
                CoreError::ClientInterrupted => "client_interrupted",
            };
            let actual = err.as_str();
            assert_eq!(actual, expected);
            assert!(seen.insert(actual), "duplicate wire string {actual}");
            let status = http_status_for_code(actual);
            assert!((400..=599).contains(&status), "bad HTTP status {status} for {actual}");
            let exit = cli_exit_status_for_code(actual);
            assert!(exit > 0, "expected non-zero CLI exit for {actual}");
        }
        assert_eq!(seen.len(), 48);
    }
}
