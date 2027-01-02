use alloc::borrow::Cow;
use alloc::string::String;

use crate::error::{LvmError, TextError, TextFault};
use crate::text::{Value, parse};

fn fault(text: &str) -> TextFault {
    match parse(text.as_bytes()) {
        Err(LvmError::Text(error)) => error.fault,
        other => panic!("no fault in the text: {other:?}"),
    }
}

#[test]
fn the_grammar_of_lvm_is_read() {
    let text = br#"
        # a comment with "signs" { } [
        a = -5 b="x \"y\" \\ \n"c = [] # after a value
        'd' { "e f" = [ 1, "two" 'three', ] }
        g = 1.5 h = bare
        a = 7
    "#;
    let root = parse(text).expect("a valid text");
    assert_eq!(root.number("a"), Some(7), "the last value wins");
    assert_eq!(root.text("b"), Some(r#"x "y" \ \n"#));
    assert_eq!(root.list("c"), Some(&[][..]));
    assert_eq!(root.value("g"), Some(&Value::Fraction));
    assert_eq!(root.text("h"), Some("bare"));
    let section = root.section("d").expect("a section");
    let list = [
        Value::Number(1),
        Value::Text(Cow::Borrowed("two")),
        Value::Text(Cow::Borrowed("three")),
    ];
    assert_eq!(section.list("e f"), Some(&list[..]));
}

#[test]
fn a_negative_number_is_not_a_size() {
    let root = parse(b"a = -5").expect("a valid text");
    assert_eq!(root.value("a"), Some(&Value::Number(-5)));
    assert_eq!(root.number("a"), None);
}

#[test]
fn hostile_text_gives_an_error() {
    for (text, expected) in [
        ("a", TextFault::Syntax),
        ("a =", TextFault::Syntax),
        ("= 1", TextFault::Syntax),
        ("}", TextFault::Syntax),
        ("a {", TextFault::Syntax),
        ("a = [1, 2", TextFault::Syntax),
        ("a = [[1]]", TextFault::Syntax),
        ("a = ,", TextFault::Syntax),
        ("\"\" = 1", TextFault::Syntax),
        ("a = \"x", TextFault::OpenString),
        ("a = \"x\\", TextFault::OpenString),
        ("a = \"x\\\"", TextFault::OpenString),
        ("a = 99999999999999999999", TextFault::Number),
        ("a = -", TextFault::Number),
    ] {
        assert_eq!(fault(text), expected, "{text}");
    }
    assert_eq!(fault(&"a{".repeat(1_000_000)), TextFault::Depth);
    let mut many = String::from("a=[");
    many.push_str(&"1,".repeat(1 << 20));
    assert_eq!(fault(&many), TextFault::Values);
}

#[test]
fn an_error_has_the_line() {
    let text = ["a = 1", "# x", "b = \"", "\"", "c"].join("\n");
    let expected = TextError {
        line: 5,
        fault: TextFault::Syntax,
    };
    let error = parse(text.as_bytes()).expect_err("a fault");
    assert!(matches!(error, LvmError::Text(error) if error == expected));
}
