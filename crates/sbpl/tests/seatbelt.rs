//! What real Seatbelts answered. These are the rows of
//! `scripts/seatbelt-order.sh` about rule order, as macOS 15.8 and 26.7 saw
//! them; the two agreed. The rows about case were run on
//! `/dir/file` with the rule in capitals.

use sbpl::decide::Verdict;

/// Rules, an operation on `/dir/file`, and whether it was allowed.
const SEEN: &[(&str, &str, bool)] = &[
    // Same operation
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(allow file-read-data (literal "/dir/file"))(deny file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    // A named operation and a wildcard
    (
        r#"(allow default)(allow file-read-data (literal "/dir/file"))(deny file-read* (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow file-read* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read* (literal "/dir/file"))(allow file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(allow file-read* (literal "/dir/file"))(deny file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(allow file-write-data (literal "/dir/file"))(deny file-write* (literal "/dir/file"))"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(deny file-write-data (literal "/dir/file"))(allow file-write* (literal "/dir/file"))"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(allow file-read-metadata)(deny file-read* (literal "/dir/file"))"#,
        "file-read-metadata",
        true,
    ),
    // A filter and none
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow file-read-data)"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow file-read*)"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(allow file-write-data (literal "/dir/file"))(deny file-write-data)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow default)"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read* (subpath "/dir"))(allow file-read* (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    // Model: three levels, all filtered
    (
        r#"(allow default)(deny file* (literal "/dir/file"))(allow file-read* (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(allow file-read* (literal "/dir/file"))(deny file* (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(deny file-read* (literal "/dir/file"))(allow file* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow file* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(allow file-read-data (literal "/dir/file"))(deny file* (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file"))(allow file-read* (literal "/dir/file"))(deny file* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(allow file-read-data (literal "/dir/file"))(deny file-read* (literal "/dir/file"))(allow file* (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    // Model: what does not match is left to the wider operation
    (
        r#"(allow default)(allow file-read-data (literal "/dir/abx"))(deny file-read* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read* (literal "/dir/file"))(allow file-read-data (literal "/dir/abx"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/abx"))(deny file-read* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-write*)(allow file-write-data (literal "/dir/abx"))"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(allow file-write-data (literal "/dir/abx"))(deny file-write*)"#,
        "file-write-data",
        false,
    ),
    // Model: filters on one of two operations
    (
        r#"(allow default)(deny file-write* (literal "/dir/file"))(allow file-write-data)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(allow file-write-data)(deny file-write* (literal "/dir/file"))"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(allow file-write* (literal "/dir/file"))(deny file-write-data)"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(deny file-write-data)(allow file-write* (literal "/dir/file"))"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(allow file-write-data (literal "/dir/file"))(deny file-write*)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(deny file* (literal "/dir/file"))(allow file-write*)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(allow file-write*)(deny file* (literal "/dir/file"))"#,
        "file-write-data",
        true,
    ),
    // Model: no filters
    (
        r#"(allow default)(deny file-write-data)(allow file-write-data)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(allow file-write-data)(deny file-write-data)"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(deny file-write-data)(allow file-write*)"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(allow file-write*)(deny file-write-data)"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(allow file-write-data)(deny file-write*)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(deny file-write*)(allow file-write-data)"#,
        "file-write-data",
        true,
    ),
    (
        r#"(allow default)(deny file-write*)(allow file*)"#,
        "file-write-data",
        false,
    ),
    (
        r#"(allow default)(deny file-write*)(allow default)"#,
        "file-write-data",
        false,
    ),
    (r#"(allow default)(deny default)"#, "file-write-data", false),
    (r#"(deny default)(allow default)"#, "file-write-data", true),
    (
        r#"(deny default)(allow file-write-data (literal "/dir/file"))"#,
        "file-write-data",
        true,
    ),
    (
        r#"(deny default)(allow file-write-data (literal "/dir/file"))(deny default)"#,
        "file-write-data",
        true,
    ),
    (r#"(deny default)"#, "file-write-data", false),
    // Model: several operations, several filters
    (
        r#"(allow default)(deny file-read-data file-write-data (literal "/dir/file"))(allow file-read* (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read* file-read-data (literal "/dir/file"))(allow file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(allow file-read-data (literal "/dir/file"))(deny file-read* file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read-data (literal "/dir/file") (literal "/dir/abx"))(allow file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(deny file-read-data (require-all (subpath "/dir") (require-not (literal "/dir/abx"))))(allow file-read-data (literal "/dir/file"))"#,
        "file-read-data",
        true,
    ),
    (
        r#"(allow default)(allow file-read-data (literal "/dir/file"))(deny file-read-data (subpath "/dir"))"#,
        "file-read-data",
        false,
    ),
    // Case, on the usual volume and on one where case counts
    (
        r#"(allow default)(deny file-read-data (literal "/DIR/FILE"))"#,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read-data (subpath "/DIR"))"#,
        "file-read-data",
        false,
    ),
    #[cfg(feature = "regex")]
    (
        r##"(allow default)(deny file-read-data (regex #"/DIR/FILE$"))"##,
        "file-read-data",
        false,
    ),
    (
        r#"(allow default)(deny file-read-data (prefix "/DIR/FI"))"#,
        "file-read-data",
        false,
    ),
];

#[test]
fn decide_agrees_with_real_seatbelts() {
    for &(rules, operation, allowed) in SEEN {
        let analysis = sbpl::ops::analyze(&sbpl::parse(rules));
        let verdict = analysis.decide(operation, "/dir/file").verdict;
        let expected = if allowed {
            Verdict::Allow
        } else {
            Verdict::Deny
        };
        assert_eq!(verdict, expected, "{operation}: {rules}");
    }
}
