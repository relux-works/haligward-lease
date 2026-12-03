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

        assert!(valid_webhook_url("https://hooks.example.test/evict"));
        assert!(!valid_webhook_url("ftp://hooks.example.test/evict"));
        assert!(!valid_webhook_url("https://hooks.example.test/\n"));
        assert!(!valid_webhook_url(""));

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
        assert_eq!(
            validate_strict_json_object(br#"{"a":"\uD800"}"#),
            Err(CoreError::InvalidJson)
        );
        assert_eq!(
            validate_strict_json_object(br#"{"a":"\uD83D\uDE00"}"#),
            Ok(())
        );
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
}
