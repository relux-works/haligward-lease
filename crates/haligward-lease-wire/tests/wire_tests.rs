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

        assert!(valid_tag_or_resource_id(&"a".repeat(128)));
        assert!(!valid_tag_or_resource_id(&"a".repeat(129)));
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
        assert_eq!(
            validate_strict_json_object(br#"{"a":1,"b":{"c":"ok"}}"#),
            Ok(())
        );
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
        assert_eq!(validate_strict_json_object(br#"{"a":"\uD800"}"#), Ok(()));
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
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(120), "]".repeat(120));
        assert_eq!(validate_strict_json_object(deep.as_bytes()), Ok(()));
        // Adversarial near-64 KiB string must complete in O(N) time (no quadratic UTF-8 rescan).
        let huge = format!("{{\"s\":\"{}\"}}", "a".repeat(65_000));
        #[cfg(not(miri))]
        let t0 = std::time::Instant::now();
        assert_eq!(validate_strict_json_object(huge.as_bytes()), Ok(()));
        #[cfg(not(miri))]
        assert!(
            t0.elapsed().as_millis() < 250,
            "strict JSON scan exceeded linear budget"
        );
        assert_eq!(
            validate_strict_json_object(br#"{"a":1} {"b":2}"#),
            Err(CoreError::InvalidJson)
        );
        let big = vec![b' '; MAX_FRAME_BYTES + 1];
        assert_eq!(
            validate_strict_json_object(&big),
            Err(CoreError::FrameTooLarge)
        );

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
            let (code, http, exit) = match err {
                CoreError::InvalidJson => ("invalid_json", Some(400), 2),
                CoreError::FrameTooLarge => ("frame_too_large", Some(413), 2),
                CoreError::UnsupportedVersion => ("unsupported_version", Some(400), 2),
                CoreError::UnknownOperation => ("unknown_operation", Some(400), 2),
                CoreError::InvalidRequest => ("invalid_request", Some(400), 2),
                CoreError::InvalidTag => ("invalid_tag", Some(400), 2),
                CoreError::InvalidResourceId => ("invalid_resource_id", Some(400), 2),
                CoreError::InvalidLeaseId => ("invalid_lease_id", Some(400), 2),
                CoreError::InvalidRequestId => ("invalid_request_id", Some(400), 2),
                CoreError::InvalidRequesterId => ("invalid_requester_id", Some(400), 2),
                CoreError::InvalidDuration => ("invalid_duration", Some(400), 2),
                CoreError::InvalidWaitMode => ("invalid_wait_mode", Some(400), 2),
                CoreError::InvalidWaitTimeout => ("invalid_wait_timeout", Some(400), 2),
                CoreError::InvalidPoolMode => ("invalid_pool_mode", Some(400), 2),
                CoreError::UnknownTag => ("unknown_tag", Some(404), 3),
                CoreError::UnknownResource => ("unknown_resource", Some(404), 3),
                CoreError::UnknownLease => ("unknown_lease", Some(404), 3),
                CoreError::UnknownRequest => ("unknown_request", Some(404), 3),
                CoreError::RequestTimedOut => ("request_timed_out", Some(409), 4),
                CoreError::RequestCancelled => ("request_cancelled", Some(409), 4),
                CoreError::LeaseReleased => ("lease_released", Some(409), 4),
                CoreError::LeaseExpired => ("lease_expired", Some(409), 4),
                CoreError::LeaseEvicted => ("lease_evicted", Some(409), 4),
                CoreError::DurationExceedsMax => ("duration_exceeds_max", Some(409), 5),
                CoreError::WaitExceedsMax => ("wait_exceeds_max", Some(409), 5),
                CoreError::AdapterRequired => ("adapter_required", Some(409), 5),
                CoreError::PoolDisabled => ("pool_disabled", Some(409), 5),
                CoreError::QueueSequenceExhausted => ("queue_sequence_exhausted", Some(409), 5),
                CoreError::RequestIdConflict => ("request_id_conflict", Some(409), 5),
                CoreError::DuplicateResourceId => ("duplicate_resource_id", Some(409), 5),
                CoreError::PoolModeMismatch => ("pool_mode_mismatch", Some(409), 5),
                CoreError::InvalidTransition => ("invalid_transition", Some(409), 5),
                CoreError::RequestNotCancellable => ("request_not_cancellable", Some(409), 5),
                CoreError::NoWaitBusy => ("no_wait_busy", Some(409), 75),
                CoreError::Unauthenticated => ("unauthenticated", Some(401), 6),
                CoreError::Forbidden => ("forbidden", Some(403), 6),
                CoreError::DaemonUnavailable => ("daemon_unavailable", Some(503), 69),
                CoreError::ClockUnavailable => ("clock_unavailable", Some(503), 69),
                CoreError::ResultUnknown => ("result_unknown", Some(503), 69),
                CoreError::StorageUnavailable => ("storage_unavailable", Some(503), 69),
                CoreError::StateCorrupt => ("state_corrupt", Some(503), 69),
                CoreError::StateIncompatible => ("state_incompatible", Some(503), 69),
                CoreError::PermissionsInvalid => ("permissions_invalid", Some(503), 69),
                CoreError::UnsafeStatePath => ("unsafe_state_path", Some(503), 69),
                CoreError::SocketPathTooLong => ("socket_path_too_long", Some(503), 69),
                CoreError::InstanceRunning => ("instance_running", Some(503), 69),
                CoreError::SocketStaleUncertain => ("socket_stale_uncertain", Some(503), 69),
                CoreError::ClientInterrupted => ("client_interrupted", None, 130),
            };
            assert!(seen.insert(code), "duplicate wire string {code}");
            assert_eq!(core_error_code(err), code);
            assert_eq!(parse_core_error_code(code), Some(err));
            assert_eq!(core_error_http_status(err), http);
            assert_eq!(http_status_for_code(code), http.unwrap_or(400));
            assert_eq!(core_error_cli_exit_status(err), exit);
            assert_eq!(cli_exit_status_for_code(code), exit);
        }
        assert_eq!(seen.len(), 48);
        assert_eq!(parse_core_error_code(""), None);
        assert_eq!(parse_core_error_code("other"), None);
        assert_eq!(http_status_for_code("other"), 400);
        assert_eq!(cli_exit_status_for_code("other"), 69);
    }

    #[test]
    fn refined_inputs_validate_owned_borrowed_and_deserialized_values() {
        macro_rules! check {
            ($ty:ident, $valid:expr, $invalid:expr) => {{
                let good = $valid;
                let bad = $invalid;
                let owned = $ty::try_from(good.to_owned());
                assert_eq!(owned, $ty::try_from(good));
                assert_eq!(owned.as_ref().map($ty::as_str), Ok(good));
                assert_eq!(
                    serde_json::from_value::<$ty>(serde_json::json!(good)).ok(),
                    owned.ok()
                );
                assert!($ty::try_from(bad).is_err());
                assert!($ty::try_from(bad.to_owned()).is_err());
                assert!(serde_json::from_value::<$ty>(serde_json::json!(bad)).is_err());
            }};
        }
        check!(Tag, "pool-1.test", "a..b");
        check!(ResourceId, "runner_2", "bad-");
        check!(ShortId, "short.", "Short");
        check!(HookName, "notify_1", "");
        check!(LeaseId, "0123456789abcdef0123456789abcdef", "123");
        check!(RequestId, "R:1", "bad/path");
        check!(RequesterId, "caller λ", "bad\n");
        check!(WebhookUrl, "https://example.test/notify", "file:///local");
        check!(ScopePattern, "prefix:pool.", "tag:pool.");
        check!(SubjectPattern, "role:ops", "role:bad:profile");
        assert!(ResourceId::try_from("a".repeat(129)).is_err());
        assert!(Tag::try_from("a".repeat(128)).is_ok());
    }

    #[test]
    fn verified_identity_checks_provider_invariants() -> Result<(), serde_json::Error> {
        let claims: Identity = serde_json::from_value(serde_json::json!({
            "iss": DEFAULT_STUB_ISSUER, "sub": "agent:runner", "kind": "agent", "iat": 100, "exp": 120,
        }))?;
        let verified = VerifiedIdentity::from_verified_stub(claims.clone(), 150);
        assert_eq!(
            verified.as_ref().map(VerifiedIdentity::as_identity),
            Ok(&claims)
        );
        assert_eq!(
            VerifiedIdentity::from_verified_stub(claims.clone(), 151),
            Err(CoreError::Unauthenticated)
        );
        let sso = Identity {
            iss: "seallink".into(),
            iat: 0,
            exp: 0,
            ..claims.clone()
        };
        assert_eq!(
            VerifiedIdentity::from_verified_sso(sso.clone()).map(VerifiedIdentity::into_identity),
            Ok(sso.clone())
        );
        assert!(VerifiedIdentity::from_verified_stub(sso, 100).is_err());
        for invalid in [
            Identity {
                sub: String::new(),
                ..claims.clone()
            },
            Identity {
                iss: String::new(),
                ..claims.clone()
            },
            Identity {
                sub: "x/../y".into(),
                ..claims.clone()
            },
            Identity {
                role_profile: "bad role".into(),
                ..claims
            },
        ] {
            assert!(VerifiedIdentity::from_verified_stub(invalid.clone(), 100).is_err());
            assert!(VerifiedIdentity::from_verified_sso(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn scope_boundaries_reject_malformed_and_neighboring_tags() {
        use haligward_lease_core::scope::scope_matches_bytes;
        for (scope, tag, expected) in [
            ("*", "", true),
            ("*", "bad..tag", false),
            ("tag:", "", false),
            ("prefix:", "", false),
            ("prefix:a", "a", true),
            ("prefix:a", "a2.b", false),
            ("prefix:a.", "a", false),
            ("prefix:a.", "a-b", false),
            ("prefix:a.", "a.b", true),
            ("prefix:a", "a_b", true),
            ("prefix:a", "a--b", false),
            ("tag:a", "a.b", false),
            ("tag:a", "a", true),
            ("prefix:.a", "a", false),
        ] {
            assert_eq!(
                scope_matches_bytes(scope.as_bytes(), tag.as_bytes()),
                expected
            );
            assert_eq!(scope_matches(scope, tag), expected);
        }
        assert!(!scope_matches_bytes(b"*", &[0xff]));
        assert!(!scope_matches_bytes(b"*", &[b'a'; 129]));
        assert!(scope_matches_bytes(b"*", &[b'a'; 128]));
    }
}
