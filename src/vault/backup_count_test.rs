use super::parse;

#[test]
fn backup_setting_keeps_malformed_fallback_but_rejects_digits_outside_the_range() {
    for value in ["", "bad-value", "-1", "1.0"] {
        assert_eq!(parse(value), Ok(None));
    }
    for value in ["101", "+000101", "999999999999999999999999999999"] {
        assert!(parse(value).is_err());
    }
    for (value, count) in [("0", 0), ("+2", 2), ("000100", 100)] {
        assert_eq!(parse(value), Ok(Some(count)));
    }
}
