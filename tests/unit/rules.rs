use crate::chat::{message::read_message_quote, validate_message_content};
use crate::user::{normalize_username, validate_new_password};
use serde_json::json;

#[test]
fn message_limit_counts_encoded_bytes_after_sanitizing() {
    let content = "界🙂";
    assert_eq!(
        validate_message_content(format!(" \0{content}\t "), 10).unwrap(),
        format!(" {content}\t ")
    );
    assert!(validate_message_content(format!(" \0{content}\t "), 9).is_err());
    assert!(validate_message_content(content.into(), 6).is_err());
}

#[test]
fn sanitized_messages_require_visible_content_and_preserve_line_breaks() {
    assert!(validate_message_content("\0\n\t ".into(), 20).is_err());
    assert_eq!(
        validate_message_content(" a\r\nb ".into(), 5).unwrap(),
        " a\nb "
    );
}

#[test]
fn username_normalization_preserves_single_hyphens_and_reserves_routes() {
    assert_eq!(normalize_username("User-42").unwrap(), "user-42");
    for name in ["AdMiN", "VERIFY-EMAIL", "Me", "ab--cd", "-ab", "ab-", "a b"] {
        assert!(normalize_username(name).is_err());
    }
}

#[test]
fn username_length_includes_both_boundaries() {
    for length in [1, 39] {
        assert!(normalize_username(&"A".repeat(length)).is_ok());
    }
    assert!(normalize_username("").is_err());
    assert!(normalize_username(&"a".repeat(40)).is_err());
}

#[test]
fn password_minimum_counts_characters_and_maximum_counts_bytes() {
    assert!(validate_new_password(&"界".repeat(14)).is_err());
    assert!(validate_new_password(&"界".repeat(15)).is_ok());
    let boundary = "🙂".repeat(256);
    assert!(validate_new_password(&boundary).is_ok());
    assert!(validate_new_password(&format!("{boundary}a")).is_err());
}

#[test]
fn optional_quotes_accept_absence_and_null() {
    for data in [json!({}), json!({"quote": null})] {
        assert!(read_message_quote(&data).unwrap().is_none());
    }
}

#[test]
fn quote_ranges_reject_negative_overflowing_and_unrecognized_fields() {
    let identifier = "0192f4c1-7a3e-7d21-9a1b-2c3d4e5f6a7b";
    let quote = |range| json!({"quote": {"message_id": identifier, "range": range}});
    assert!(
        read_message_quote(&quote(json!({"start": 0, "end": 1})))
            .unwrap()
            .is_some()
    );
    for range in [
        json!({"start": -1, "end": 1}),
        json!({"start": 0, "end": 4294967296_u64}),
        json!({"start": 0, "end": 1, "extra": true}),
    ] {
        assert!(read_message_quote(&quote(range)).is_err());
    }
}
