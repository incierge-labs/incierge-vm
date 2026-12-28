// SPDX-License-Identifier: Apache-2.0
//! Parts of the programs for the guest OS that need no system. Their crate is built for
//! `aarch64-unknown-none` and has no tests of its own.

extern crate alloc;

#[allow(dead_code)]
#[path = "../../ivm-guest-user/src/cc/mod.rs"]
mod cc;
#[path = "../../ivm-guest-user/src/host.rs"]
mod host;
#[path = "../../ivm-guest-user/src/objective.rs"]
mod objective;
#[path = "../../ivm-guest-user/src/paths.rs"]
mod paths;
#[path = "../../ivm-guest-user/src/patience.rs"]
mod patience;
#[allow(dead_code)]
#[path = "../../ivm-guest-user/src/repair.rs"]
mod repair;
#[allow(dead_code)]
#[path = "../../ivm-guest-user/src/tests.rs"]
mod tests;

use std::cell::Cell;
use std::rc::Rc;

use host::{ALREADY_COMMITTED, STALE_EPOCH, Submission};
use ivm_guest_core::abi::{MAX_ARGS, MAX_PATH};
use paths::Naming;

/// Compile a function with this body.
fn compile(body: &str) -> Result<Vec<u8>, String> {
    let source = format!("long start(char *args, long len) {{ {body} return 0; }}");
    cc::compile(&[source.as_bytes()]).map_err(|e| e.message)
}

#[test]
fn a_zero_byte_does_not_split_an_argument() {
    assert_eq!(tests::parse(b"name|a\0b|0|"), Err(1));
    let parsed = tests::parse(b"name|a b|0|").unwrap();
    assert_eq!(parsed[0].args, b"a\0b\0");
}

#[test]
fn every_constant_zero_is_a_null_pointer() {
    for zero in ["0", "1 - 1", "(long)0", "!1", "sizeof(long) - 8"] {
        compile(&format!(
            "long *p = {zero}; p = {zero}; p = len ? p : {zero};"
        ))
        .unwrap();
        compile(&format!("long *p = 0; if (p == {zero}) return 1;")).unwrap();
    }
    for other in ["1", "2 - 1", "len", "len - len"] {
        let error = compile(&format!("long *p = {other};")).unwrap_err();
        assert!(error.contains("a number is no pointer"), "{other}: {error}");
        compile(&format!("long *p = 0; p = len ? p : {other};")).unwrap_err();
    }
}

#[test]
fn a_choice_between_a_pointer_and_a_void_pointer_is_a_void_pointer() {
    let variables = "long *p = 0; void *q = 0; char *c = 0;";
    for choice in ["len ? p : q", "len ? q : p"] {
        compile(&format!("{variables} void *r = {choice};")).unwrap();
        // It points to nothing that has a type.
        compile(&format!("{variables} return *({choice});")).unwrap_err();
    }
    // A null pointer constant has no say in the type.
    compile(&format!("{variables} return *(len ? p : (void *)0);")).unwrap();
    for choice in ["len ? p : c", "len ? q : 1", "len ? 1 : (void *)0"] {
        let error = compile(&format!("{variables} void *r = {choice};")).unwrap_err();
        assert!(error.contains("different types"), "{choice}: {error}");
    }
}

/// Compile a program that has this outside of functions.
fn declare(outside: &str) -> Result<Vec<u8>, String> {
    let source = format!("{outside} long start(char *args, long len) {{ return 0; }}");
    cc::compile(&[source.as_bytes()]).map_err(|e| e.message)
}

#[test]
fn a_variable_outside_of_functions_is_known_in_its_own_initializer() {
    // Both make the same program, so the size is the right one.
    for (own, same) in [
        ("long x = sizeof x;", "long x = 8;"),
        ("char x[3] = { sizeof(x) };", "char x[3] = { 3 };"),
    ] {
        assert_eq!(declare(own).unwrap(), declare(same).unwrap(), "{own}");
    }
    for (bad, why) in [
        ("long x = x;", "before the program runs"),
        ("char x[] = { sizeof(x) };", "not known yet"),
        ("long x = sizeof y;", "there is no y"),
        ("long x = 1; long x = 2;", "defined twice"),
    ] {
        let error = declare(bad).unwrap_err();
        assert!(error.contains(why), "{bad}: {error}");
    }
}

#[test]
fn a_pointer_outside_of_functions_can_start_with_a_cast() {
    let null = declare("long *p = 0;").unwrap();
    for cast in ["(void *)0", "(long *)0", "(long *)(void *)0"] {
        assert_eq!(declare(&format!("long *p = {cast};")).unwrap(), null);
    }
    assert_eq!(
        declare("void *p = (void *)\"text\";").unwrap(),
        declare("void *p = \"text\";").unwrap()
    );
    let error = declare("long y; long *p = (long *)y;").unwrap_err();
    assert!(error.contains("before the program runs"), "{error}");
}

/// Where the data of an executable is in memory, and what of it is in the file.
fn data_of(file: &[u8]) -> (u64, &[u8]) {
    let word = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap());
    // The third segment.
    let header = 64 + 2 * 56;
    let (offset, len) = (word(header + 8) as usize, word(header + 32) as usize);
    (word(header + 16), &file[offset..offset + len])
}

#[test]
fn a_variable_outside_of_functions_can_start_with_the_address_of_another_one() {
    // The pointer is the only one with a value, so it comes first, and `a` right after it.
    // Offsets are in bytes.
    for (value, offset) in [
        ("&a", 0),
        ("a", 0),
        ("&a[0]", 0),
        ("&a[2]", 16),
        ("a + 3", 24),
        ("1 + a", 8),
        ("&a[3] - 2", 8),
        // One after the last is an address, too.
        ("a + sizeof(a) / sizeof(a[0])", 32),
        ("&*a", 0),
        ("(long *)a + 1", 8),
        ("(char *)a + 3", 3),
        ("(void *)&a[1]", 8),
        ("1 ? &a[1] : 0", 8),
        ("0 ? &a[1] : a", 0),
    ] {
        let file = declare(&format!("long a[4]; void *p = {value};")).unwrap();
        let (start, data) = data_of(&file);
        let expected = start + 8 + offset;
        assert_eq!(data, expected.to_le_bytes(), "{value}");
    }

    // It can also be in an array, or be that of the variable itself.
    let file = declare("long x = 7; long *q[3] = { &x, 0, &x + 1 };").unwrap();
    let (start, data) = data_of(&file);
    let words: Vec<u64> = data
        .chunks(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
        .collect();
    assert_eq!(words, [7, start, 0, start + 8]);
    let file = declare("void *p = &p;").unwrap();
    let (start, data) = data_of(&file);
    assert_eq!(data, start.to_le_bytes());

    // Strings are somewhere else, but an offset means the same.
    let word = |outside: &str| {
        let file = declare(outside).unwrap();
        u64::from_le_bytes(data_of(&file).1.try_into().unwrap())
    };
    let text = word("char *p = \"text\";");
    assert_eq!(word("char *p = \"text\" + 2;"), text + 2);
    assert_eq!(word("char *p = &\"text\"[3];"), text + 3);
}

#[test]
fn an_address_that_has_to_be_loaded_or_computed_is_not_known_before() {
    let variables = "long x; long *p = &x; long i = 1; long a[4]; long *f(void) { return p; }";
    for bad in [
        "p",
        "&*p",
        "p + 1",
        "&p[1]",
        "&a[i]",
        "a + i",
        "a - i",
        "f()",
        "i ? p : &x",
        "(p, &x)",
    ] {
        let error = declare(&format!("{variables} long *q = {bad};")).unwrap_err();
        assert!(error.contains("before the program runs"), "{bad}: {error}");
    }
    // It has a type, as everywhere, and is no number.
    for bad in [
        "long *q = &p;",
        "char *q = &x;",
        "long q = &x;",
        "char q = a;",
    ] {
        declare(&format!("{variables} {bad}")).unwrap_err();
    }
    // Control.
    declare(&format!("{variables} long *q = &x; long **r = &p;")).unwrap();
}

#[test]
fn what_is_const_cannot_be_changed() {
    let variables = "const long x = 1; long y = 2; const long a[2] = { 1, 2 }; \
        const long *p = &y; long *const q = &y; const char *s = \"s\"; const long *r[1] = { p };";
    for bad in [
        "x = 2;",
        "x += 2;",
        "x++;",
        "--x;",
        "(x) = 2;",
        "a[0] = 3;",
        "*p = 3;",
        "p[1]++;",
        "*(p + 1) = 3;",
        "*(1 + p) = 3;",
        "*p++ = 3;",
        "*(len ? p : q) = 3;",
        "*(len, p) = 3;",
        "*(p = q) = 3;",
        "*&x = 3;",
        "*(const long *)q = 3;",
        "q = 0;",
        "q++;",
        "s[0] = 'x';",
        "*r[0] = 3;",
        "for (const long i = 0; i < 3; i++) ;",
    ] {
        let error = compile(&format!("{variables} {bad}")).unwrap_err();
        assert!(error.contains("this is const"), "{bad}: {error}");
    }
    for good in [
        "y = x;",
        "p = &x; p++;",
        "*q = 3; q[0]++;",
        "s = 0;",
        "r[0] = &x;",
        "*(long *)p = 3;",
        "y = *p + a[1] + sizeof(const long);",
        "long z = x; z++;",
        "{ long x = 1; x = 2; }",
    ] {
        compile(&format!("{variables} {good}")).unwrap();
    }
    for (outside, is_good) in [
        ("const long g = 1; void f() { g = 2; }", false),
        ("long g = 1; void f() { g = 2; }", true),
        ("void f(const char s[]) { s[0] = 1; }", false),
        ("void f(const char s[]) { s++; }", true),
        ("void f(const long n) { n--; }", false),
        (
            "const char *g; const char *f() { return g; } void h() { *f() = 1; }",
            false,
        ),
        (
            "char *g; char *f() { return g; } void h() { *f() = 1; }",
            true,
        ),
    ] {
        assert_eq!(declare(outside).is_ok(), is_good, "{outside}");
    }
}

#[test]
fn a_parameter_is_known_to_those_that_follow() {
    let size = |parameters: &str| {
        declare(&format!(
            "long n; long f({parameters}) {{ return sizeof a[0]; }}"
        ))
    };
    let expected = size("char n, long a[][1]").unwrap();
    assert_eq!(size("char n, long a[][sizeof(n)]").unwrap(), expected);
    // Control: without that parameter, it is the variable outside.
    assert_eq!(
        size("char m, long a[][sizeof(n)]").unwrap(),
        size("char m, long a[][8]").unwrap()
    );
    // Also without a body, and not after the end of the list.
    declare("long f(char m, long a[][sizeof(m)]);long f(char m, long a[][1]) { return 0; }")
        .unwrap();
    let error = declare("void f(char m) { } long x = sizeof m;").unwrap_err();
    assert!(error.contains("there is no m"), "{error}");
    let error = declare("void f(char m, long m) { }").unwrap_err();
    assert!(error.contains("defined twice"), "{error}");
    let error = declare("void f(char m, long) { }").unwrap_err();
    assert!(error.contains("has no name"), "{error}");
}

#[test]
fn a_function_cannot_be_declared_again_with_another_const() {
    let body = "{ return 0; }";
    for (first, second, is_good) in [
        ("long *f(void)", "const long *f(void)", false),
        ("const long *f(void)", "long *f(void)", false),
        ("const long *f(void)", "const long *f(void)", true),
        ("long f(char *p)", "long f(const char *p)", false),
        ("long f(const char *p)", "long f(const char p[])", true),
        // Of the value itself, this is no part of the type of the function.
        ("long f(long n)", "long f(const long n)", true),
        ("long f(char *p)", "long f(char *const p)", true),
        ("const long f(void)", "long f(void)", true),
    ] {
        let result = declare(&format!("{first}; {second} {body}"));
        assert_eq!(result.is_ok(), is_good, "{first}, {second}: {result:?}");
        if let Err(error) = result {
            assert!(error.contains("something else"), "{error}");
        }
    }
}

#[test]
fn an_array_in_a_function_has_a_limit_on_its_values() {
    let text = |length: &str, count: usize| {
        compile(&format!("char a[{length}] = \"{}\";", "x".repeat(count)))
    };
    // With the zero at the end, these are 1024.
    text("", 1023).unwrap();
    text("1024", 1024).unwrap();
    for (length, count) in [("", 1024), ("120000", 120_000), ("120000", 1)] {
        let error = text(length, count).unwrap_err();
        assert!(error.contains("too many values"), "{length}: {error}");
    }
    let numbers = |count: usize| compile(&format!("long a[] = {{ {} }};", "1,".repeat(count)));
    numbers(1024).unwrap();
    assert!(numbers(1025).unwrap_err().contains("too many values"));
    // Control: outside of functions, there can be more.
    declare(&format!("char a[] = \"{}\";", "x".repeat(5000))).unwrap();
}

#[test]
fn an_enum_has_at_least_one_constant() {
    for bad in ["enum {};", "enum { };", "enum { , };", "enum { A, , };"] {
        let error = declare(bad).unwrap_err();
        assert!(error.contains("expected a name"), "{bad}: {error}");
    }
    // Control: a comma after the last one is fine, and changes nothing.
    let expected = declare("long x = 5;").unwrap();
    for good in [
        "enum { A = 5 }; long x = A;",
        "enum { A = 5, }; long x = A;",
        "enum { A = 4, B }; long x = B;",
        "enum { A = 4, B, }; long x = B;",
    ] {
        assert_eq!(declare(good).unwrap(), expected, "{good}");
    }
}

#[test]
fn a_pointer_is_no_constant_even_if_it_is_zero() {
    for bad in ["1 ? 0 : &x", "0 ? &x : 0", "1 ? 0 : (void *)0"] {
        for outside in [
            format!("long x; enum {{ N = {bad} }};"),
            format!("long x; long a[{bad}];"),
        ] {
            let error = declare(&outside).unwrap_err();
            assert!(error.contains("a pointer is no number"), "{bad}: {error}");
        }
    }
    // Control: numbers are fine, and so are pointers where one is expected.
    let expected = declare("long x = 2;").unwrap();
    for good in ["1 ? 2 : 0", "0 ? 0 : 2", "sizeof(long *) / 4"] {
        let file = declare(&format!("enum {{ N = {good} }}; long x = N;"));
        assert_eq!(file.unwrap(), expected, "{good}");
    }
    for good in [
        "enum { N = (long)(1 ? 0 : &x) };",
        "enum { N = sizeof(&x) };",
        "long *p = 1 ? 0 : &x;",
        "long *p = 0 ? &x : 0;",
    ] {
        declare(&format!("long x; {good}")).unwrap();
    }
}

/// What the compiler puts in front of programs.
const RUNTIME: &str = include_str!("../../ivm-guest-user/lib/rt.c");

#[test]
fn the_runtime_has_room_for_all_arguments_that_the_kernel_passes() {
    // An array needs a length, so this is only a program if the condition is true.
    let has_room = |count: usize| {
        let room = "sizeof(arguments) / sizeof(arguments[0])";
        let source = format!(
            "char check[{room} >= {count} && MAX_ARGS >= {count} ? 1 : 0];
            long main(long argc, char **argv) {{ return argc; }}"
        );
        cc::compile(&[RUNTIME.as_bytes(), source.as_bytes()]).map_err(|e| e.message)
    };
    // Each takes at least the zero at its end.
    has_room(MAX_ARGS).unwrap();
    // Control: the condition can be false.
    let error = has_room(1 << 30).unwrap_err();
    assert!(error.contains("no length for an array"), "{error}");
}

#[test]
fn a_string_for_an_array_can_be_in_braces() {
    for (braces, same) in [
        ("char s[] = {\"hello\"};", "char s[] = \"hello\";"),
        ("char s[] = { \"hello\", };", "char s[] = \"hello\";"),
        ("char s[] = { \"he\" \"llo\" };", "char s[] = \"hello\";"),
        ("char s[9] = { \"hello\" };", "char s[9] = \"hello\";"),
        // There is no room for the zero.
        ("char s[5] = { \"hello\" };", "char s[5] = \"hello\";"),
        (
            "char s[2][3] = { { \"ab\" }, { \"c\", }, };",
            "char s[2][3] = { \"ab\", \"c\" };",
        ),
    ] {
        // Both make the same program, in and outside of functions.
        assert_eq!(declare(braces).unwrap(), declare(same).unwrap(), "{braces}");
        assert_eq!(compile(braces).unwrap(), compile(same).unwrap(), "{braces}");
    }
    // These are characters of a string, and no strings.
    compile("char s[] = { \"abc\"[1] };").unwrap();
    compile("char s[] = { \"abc\"[1], *\"abc\", 'x' };").unwrap();
    for (bad, why) in [
        ("char s[4] = { \"hello\" };", "longer than the array"),
        ("char s[] = { \"hello\", 'x' };", "a pointer is no number"),
        ("char s[] = { \"hello\", \"x\" };", "a pointer is no number"),
        ("char s[] = { \"hello\",, };", "a pointer is no number"),
        ("char s[] = { \"hello\"", "a pointer is no number"),
        ("long s[] = { \"hello\" };", "a pointer is no number"),
        ("char s[] = { };", "there are no values"),
    ] {
        let error = declare(bad).unwrap_err();
        assert!(error.contains(why), "{bad}: {error}");
    }
    // The limit is the same with braces.
    let text = "x".repeat(1024);
    let error = compile(&format!("char a[] = {{ \"{text}\" }};")).unwrap_err();
    assert!(error.contains("too many values"), "{error}");
    // Control: this is a pointer to a string.
    declare("char *s[] = { \"hello\" };").unwrap();
}

#[test]
fn a_pointer_can_be_equal_to_zero_but_not_less() {
    let variables = "long *p = 0; long *q = 0; void *v = 0;";
    for sign in ["<", "<=", ">", ">="] {
        for bad in [format!("p {sign} 0"), format!("0 {sign} p")] {
            let error = compile(&format!("{variables} return {bad};")).unwrap_err();
            assert!(error.contains("with these types"), "{bad}: {error}");
        }
        for good in ["p {} q", "p {} v", "len {} 0"] {
            let good = good.replace("{}", sign);
            compile(&format!("{variables} return {good};")).unwrap();
        }
    }
    for good in ["p == 0", "0 != p", "v == 0"] {
        compile(&format!("{variables} return {good};")).unwrap();
    }
}

#[test]
fn a_null_pointer_constant_has_no_order_even_as_a_void_pointer() {
    let variables = "long *p = 0; void *v = 0;";
    for sign in ["<", "<=", ">", ">="] {
        for bad in ["p {} (void *)0", "(void *)0 {} p", "v {} (void *)0"] {
            let bad = bad.replace("{}", sign);
            let error = compile(&format!("{variables} return {bad};")).unwrap_err();
            assert!(error.contains("with these types"), "{bad}: {error}");
        }
        // Control: these are pointers of some type, and no constants of that kind.
        for good in ["p {} (long *)0", "p {} (void *)p"] {
            let good = good.replace("{}", sign);
            compile(&format!("{variables} return {good};")).unwrap();
        }
    }
    for good in ["p == (void *)0", "(void *)0 != p"] {
        compile(&format!("{variables} return {good};")).unwrap();
    }
}

#[test]
fn a_function_after_another_declaration_has_no_body() {
    for bad in [
        "long x, f(long n) { return n; }",
        "long x, y = 2, *f(void) { return 0; }",
    ] {
        let error = declare(bad).unwrap_err();
        assert!(error.contains("expected ;"), "{bad}: {error}");
    }
    let whole = "long x, start(char *args, long len) { return 0; }";
    cc::compile(&[whole.as_bytes()]).unwrap_err();
    // Control: it can be declared there, and defined on its own.
    declare("long x, f(long n); long f(long n) { return n; }").unwrap();
}

#[test]
fn a_prototype_can_be_anywhere_in_a_declaration() {
    let body = "long f(void) { return 0; }";
    let alone = declare(&format!("long f(void); long x; {body}")).unwrap();
    for both in ["long f(void), x;", "long x, f(void);"] {
        assert_eq!(declare(&format!("{both} {body}")).unwrap(), alone, "{both}");
    }
    declare(&format!(
        "static long f(void), a = 2, *g(long n), b[2] = {{ 3, 4 }}, h(void); \
         {body} long *g(long n) {{ return b + n + a; }} long h(void) {{ return *g(f()); }}"
    ))
    .unwrap();
    for (bad, why) in [
        // Only what stands alone can have a body.
        ("long f(void), g(void) { return 0; }", "expected ;"),
        ("long f(void) { return 0; }, x;", "expected a type"),
        ("long f(void), ;", "expected a name"),
        ("long f(void) x;", "expected {"),
        // What comes after it is checked as everywhere.
        (
            "long f(void), f; long f(void) { return 0; }",
            "defined twice",
        ),
        ("long f(void), x;", "has no body"),
    ] {
        let error = declare(bad).unwrap_err();
        assert!(error.contains(why), "{bad}: {error}");
    }
}

#[test]
fn a_path_in_the_root_has_one_slash() {
    assert_eq!(paths::join(b"/", "build"), b"/build");
    assert_eq!(paths::join(b"/work", "build"), b"/work/build");
    assert_eq!(paths::beside(b"/a.c", "lock"), b"/lock");
    assert_eq!(paths::beside(b"/work/a.c", "lock"), b"/work/lock");
}

#[test]
fn zeros_after_the_values_of_an_array_are_not_in_the_file() {
    let whole = 16 << 20;
    let file = declare(&format!("char data[{whole}] = {{ 1 }};")).unwrap();
    assert!(file.len() < 8192, "{}", file.len());
    // The third segment is the data: what is in the file, and what is in memory.
    let word = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap());
    let header = 64 + 2 * 56;
    assert_eq!((word(header + 32), word(header + 40)), (1, whole));
    assert_eq!(file[word(header + 8) as usize..], [1]);

    // Only one variable can be the last one, wherever it is declared.
    let file = declare("char big[8000000] = { 1 }; long small = 2; char none[9];").unwrap();
    assert!(file.len() < 8192, "{}", file.len());
    let error = declare("char a[8000000] = { 1 };\nchar b[8000000] = { 1 };").unwrap_err();
    assert!(error.contains("too large"), "{error}");
}

#[test]
fn a_change_does_not_merge_with_what_is_next_to_it() {
    let all = |source: &str| -> Vec<String> {
        let changes = repair::changes(source.as_bytes()).unwrap();
        let files = changes.iter().map(|c| c.apply(source.as_bytes()));
        files.map(|f| String::from_utf8(f).unwrap()).collect()
    };
    assert_eq!(all("a+-b"), ["a- -b", "a+ +b"]);
    assert!(all("a**p").contains(&"a/ *p".into()));
    assert!(all("a-+b").contains(&"a+ +b".into()));
    // Control: a space is only where it is needed.
    assert_eq!(all("a+b"), ["a-b"]);
    assert_eq!(all("a<b"), ["a<=b", "a>b", "a>=b"]);

    // A character becomes a number, which could be a part of the word next to it.
    assert_eq!(all("return'a';"), ["return 98;", "return 96;"]);
    assert_eq!(all("'a'else"), ["98 else", "96 else"]);
    assert_eq!(all("return('a');"), ["return(98);", "return(96);"]);

    // Whatever is changed, it is one token.
    let source = "a+-b-+c**d*&e/-f%-g<-h>-i==-j&&&k||!l+=-m- -1";
    let kinds = |text: &[u8]| -> Vec<_> {
        let tokens = cc::lex::tokens(text).unwrap();
        tokens.into_iter().map(|t| t.kind).collect()
    };
    let before = kinds(source.as_bytes());
    for change in repair::changes(source.as_bytes()).unwrap() {
        let after = kinds(&change.apply(source.as_bytes()));
        assert_eq!(after.len(), before.len(), "{change:?}");
        let changed = before.iter().zip(&after).filter(|(a, b)| a != b);
        assert_eq!(changed.count(), 1, "{change:?}");
    }
}

#[test]
fn an_error_in_the_code_of_a_function_is_where_it_is_defined() {
    let start = "long big(long n);\nlong start(char *args, long len) { return big(len); }";
    let big = |count| {
        let body = "n = n * 3;".repeat(count);
        format!("\n\nlong big(long n) {{ {body} return n; }}")
    };
    let error = cc::compile(&[start.as_bytes(), big(50_000).as_bytes()]).unwrap_err();
    assert!(error.message.contains("too large"), "{error}");
    assert_eq!((error.file, error.line), (1, 3));
    // Control: a shorter one is no error, and one that is missing is where it was declared.
    cc::compile(&[start.as_bytes(), big(5).as_bytes()]).unwrap();
    let error = cc::compile(&[start.as_bytes()]).unwrap_err();
    assert_eq!((error.file, error.line), (0, 1), "{error}");
}

#[test]
fn a_sum_can_be_as_deep_as_the_limit_says() {
    let sum = |count: usize| compile(&format!("len = {};", vec!["1"; count].join(" + ")));
    // The assignment is one more level.
    for count in [129, 255] {
        sum(count).unwrap();
    }
    for count in [256, 5000] {
        assert!(sum(count).unwrap_err().contains("too long"), "{count}");
    }
}

#[test]
fn a_scaled_index_counts_for_the_depth_of_an_expression() {
    let product = |count: usize| vec!["1"; count].join(" * ");
    // An index of a `long *` is multiplied by the size, which is one more level.
    for (ty, most) in [("long", 254), ("char", 255)] {
        for (before, after) in [("p + ", ""), ("p - ", ""), ("", " + p")] {
            let add = |count| {
                let index = product(count);
                compile(&format!("{ty} *p = 0; {before}{index}{after};"))
            };
            add(most).unwrap();
            let error = add(most + 1).unwrap_err();
            assert!(error.contains("too long"), "{ty}, {before}{after}: {error}");
        }
    }
}

#[test]
fn an_objective_with_a_zero_byte_in_a_value_makes_no_sense() {
    let text = b"# For people.\ntask repair\nsource /work/a.c\ntests /work/a.tests\n";
    assert_eq!(objective::value(text, b"task"), Some(&b"repair"[..]));
    assert_eq!(
        objective::value(text, b"tests"),
        Some(&b"/work/a.tests"[..])
    );
    assert_eq!(objective::value(text, b"test"), None);
    // The test runner would take the second part for its scratch directory.
    let text = b"task repair\ntests /work/a.tests\0/work/other\n";
    assert_eq!(objective::value(text, b"tests"), None);
    assert_eq!(objective::value(text, b"task"), Some(&b"repair"[..]));
}

#[test]
fn output_is_compared_as_a_whole_however_it_is_read() {
    let compare = |mut printed: &[u8], most: usize| {
        tests::is_output(b"3 7\n", |into| {
            let len = most.min(into.len()).min(printed.len());
            into[..len].copy_from_slice(&printed[..len]);
            printed = &printed[len..];
            Ok::<_, ()>(len)
        })
    };
    // Four bytes at a time, the first read returns just what is expected.
    for most in 1..=8 {
        assert_eq!(compare(b"3 7\n", most), Ok(true), "{most} at a time");
        for other in [&b""[..], b"3 7", b"3 8\n", b"3 7\n3 7\n"] {
            assert_eq!(compare(other, most), Ok(false), "{most} at a time");
        }
    }
    assert_eq!(tests::is_output(b"", |_| Err("lost")), Err("lost"));
    // A reader that says it has read more than there was room for has not read this.
    for much in [2, usize::MAX] {
        assert_eq!(tests::is_output(b"", |_| Ok::<_, ()>(much)), Ok(false));
        let mut reads = 0;
        let is_output = tests::is_output(b"\0\0", |_| {
            reads += 1;
            Ok::<_, ()>(if reads == 1 { 1 } else { much.max(3) })
        });
        assert_eq!((is_output, reads), (Ok(false), 2));
    }
}

/// An absolute path that is so long, in directories with names of up to 50 bytes.
fn path_of(len: usize) -> Vec<u8> {
    let mut path = b"/work".to_vec();
    while path.len() < len {
        // No name can be empty, so there is never just a slash left.
        let name = (len - path.len() - 1).min(50);
        let name = if len - path.len() - 1 - name == 1 {
            name - 1
        } else {
            name
        };
        path.push(b'/');
        path.resize(path.len() + name, b'd');
    }
    assert_eq!(path.len(), len);
    path
}

#[test]
fn what_is_made_on_the_way_fits_wherever_a_file_can_be() {
    let room = "/new".len();
    let mut further_up = 0;
    for len in 9..=MAX_PATH {
        let path = [&path_of(len - 2)[..], b"/f"].concat();
        for (process, n) in [(1, 0), (12, 3), (u64::from(u32::MAX), 1000)] {
            let new = paths::private(&path, Naming::Usual, process, n, room);
            assert!(new.len() + room <= MAX_PATH, "{len}: {}", new.len());
            // It is in a directory that there is, as the file is in there, too.
            let end = new.iter().rposition(|&b| b == b'/').unwrap();
            assert!(path.starts_with(&new[..=end]), "{len}");
            assert_eq!(new[end + 1..], *format!(".new-{process}-{n}").as_bytes());
            // It is only further up if there is no room next to the file.
            let beside = paths::beside(&path, &format!(".new-{process}-{n}"));
            let is_beside = beside.len() + room <= MAX_PATH;
            assert_eq!(new == beside, is_beside, "{len}");
            assert_eq!(paths::are_beside(&new, &path), is_beside, "{len}");
            further_up += usize::from(!is_beside);
        }
    }
    // Control: with the name, 12, 13 and 24 bytes were too much for the longest ones.
    assert_eq!(further_up, 11 + 12 + 23);
}

#[test]
fn a_place_near_a_path_has_room_to_the_last_byte() {
    // The directory has 244 bytes with its slash.
    let path = [&path_of(243)[..], b"/f"].concat();
    let up = path_of(243);
    let up = &up[..=up.iter().rposition(|&b| b == b'/').unwrap()];
    let near = |name: &str, room| paths::nearest(&path, name, room);
    assert_eq!(near("12345678", 4), paths::beside(&path, "12345678"));
    assert_eq!(near("12345678", 5), [up, b"12345678"].concat());
    assert_eq!(near("123456789", 4), [up, b"123456789"].concat());
    // The root is the last one. If there is no room in it, either, the kernel can say so.
    assert_eq!(paths::nearest(b"/a/b", "c", MAX_PATH - 2), b"/c");
    assert_eq!(paths::nearest(b"/a/b", "c", MAX_PATH - 1), b"/a/c");
}

#[test]
fn short_names_are_all_different_and_leave_more_room() {
    let path = [&path_of(243)[..], b"/f"].concat();
    let room = "/new".len();
    // Where a usual name does not fit, a short one does.
    let usual = paths::private(&path, Naming::Usual, 12, 0, room);
    assert!(!paths::are_beside(&usual, &path));
    let short = |n| paths::private(&path, Naming::Short, 12, n, room);
    let mut names: Vec<_> = (0..2000).map(short).collect();
    assert!(names.iter().all(|name| paths::are_beside(name, &path)));
    assert_eq!(names[0].len(), path.len());
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 2000);
}

#[test]
fn room_that_cannot_be_counted_is_no_room() {
    for room in [usize::MAX, usize::MAX - 1, usize::MAX - 2, MAX_PATH] {
        assert_eq!(paths::nearest(b"/a", "x", room), b"/x", "{room}");
        // It is not further up, as there is no room there, either.
        assert_eq!(paths::nearest(b"/a/b", "x", room), b"/a/x", "{room}");
        let private = paths::private(b"/a/b", Naming::Short, 1, 0, room);
        assert_eq!(private, b"/a/0", "{room}");
    }
}

/// Something that is free from `free_at` on, for a process with a clock of its own. Every
/// attempt takes `cost`. Returns whether it got it, the time, and the number of attempts.
fn wait_for(free_at: u64, limit: u64, tick: u64, cost: u64) -> (bool, u64, u32) {
    wait_after(0, free_at, limit, tick, cost)
}

/// The same, if `prepared` has passed already before the first attempt.
fn wait_after(prepared: u64, free_at: u64, limit: u64, tick: u64, cost: u64) -> (bool, u64, u32) {
    let (now, attempts, held) = (Cell::new(prepared), Cell::new(0), Rc::new(()));
    let got: Result<_, ()> = patience::retry(
        (limit, tick),
        || now.get(),
        |ns| now.set(now.get() + ns),
        || {
            let is_free = now.get() >= free_at;
            now.set(now.get() + cost);
            attempts.set(attempts.get() + 1);
            Ok(is_free.then(|| held.clone()))
        },
    );
    let got = got.unwrap();
    // Whoever does not get it does not keep it, either.
    assert_eq!(Rc::strong_count(&held), 1 + usize::from(got.is_some()));
    (got.is_some(), now.get(), attempts.get())
}

#[test]
fn nobody_waits_past_a_deadline_or_gets_something_after_it() {
    // What is free is there at once, however short the wait is.
    assert_eq!(wait_for(0, 0, 5, 0), (true, 0, 1));
    assert_eq!(wait_for(0, 1, 5, 0), (true, 0, 1));
    // But the first attempt can be over too late, too.
    assert_eq!(wait_for(0, 1, 5, 9), (false, 9, 1));
    assert_eq!(wait_for(0, 9, 5, 9), (false, 9, 1));
    assert_eq!(wait_for(0, 10, 5, 9), (true, 9, 1));
    assert_eq!(wait_for(7, 100, 5, 0), (true, 10, 3));
    // It is free after the deadline, but before a whole tick is over.
    assert_eq!(wait_for(2, 1, 5, 0), (false, 1, 1));
    assert_eq!(wait_for(12, 11, 5, 0), (false, 11, 3));
    assert_eq!(wait_for(1, 0, 5, 0), (false, 0, 1));
    // Exactly at the deadline is too late.
    assert_eq!(wait_for(10, 10, 5, 0), (false, 10, 2));
    // The second attempt begins in time and has it, but it is over when that is done.
    assert_eq!(wait_for(3, 10, 5, 3), (false, 11, 2));
    assert_eq!(wait_for(3, 12, 5, 3), (true, 11, 2));
}

#[test]
fn what_is_done_before_the_first_attempt_counts() {
    // Nothing is left for an attempt, so there is none, though it is free.
    assert_eq!(wait_after(10, 0, 10, 5, 0), (false, 10, 0));
    assert_eq!(wait_after(11, 0, 10, 5, 0), (false, 11, 0));
    // Control: there is just enough left, and it is in time.
    assert_eq!(wait_after(9, 0, 10, 5, 0), (true, 9, 1));
    // The attempt begins in time, but is over at the deadline.
    assert_eq!(wait_after(8, 0, 10, 5, 2), (false, 10, 1));
    assert_eq!(wait_after(8, 0, 10, 5, 1), (true, 9, 1));
    // Only what is left is waited for, not all of the limit again.
    assert_eq!(wait_after(8, 100, 10, 5, 0), (false, 10, 1));
}

#[test]
fn without_a_wait_there_is_one_attempt_whatever_it_takes() {
    assert_eq!(wait_for(0, 0, 5, 9), (true, 9, 1));
    assert_eq!(wait_after(7, 0, 0, 5, 9), (true, 16, 1));
    // Control: what somebody else has is not there, and nobody waits for it.
    assert_eq!(wait_after(7, 8, 0, 5, 0), (false, 7, 1));
    assert_eq!(wait_for(1, 0, 5, 9), (false, 9, 1));
}

#[test]
fn an_attempt_that_fails_is_not_repeated() {
    let mut attempts = 0;
    let result: Result<Option<()>, _> = patience::retry(
        (100, 5),
        || 0,
        |_| {},
        || {
            attempts += 1;
            if attempts < 3 {
                Ok(None)
            } else {
                Err("denied")
            }
        },
    );
    assert_eq!((result, attempts), (Err("denied"), 3));
}

#[test]
fn a_reason_is_whole_whatever_is_in_it() {
    let answer = |reason: &[u8]| {
        let mut answer = [host::UNUSED; 16];
        answer[..reason.len()].copy_from_slice(reason);
        answer[..host::reason_len(&answer)].to_vec()
    };
    // The last one was cut off in the middle of a character.
    for reason in [
        &b""[..],
        b"denied",
        b"no \0 end",
        b"\0first",
        b"last\0",
        b"0123456789abcdef",
        &"0123456789abcd\u{3042}".as_bytes()[..16],
    ] {
        assert_eq!(answer(reason), reason);
    }
    // Control: there is no such byte in any character.
    let mut bytes = [0; 4];
    let mut all = (0..=u32::from(char::MAX)).filter_map(char::from_u32);
    assert!(all.all(|c| !c.encode_utf8(&mut bytes).as_bytes().contains(&host::UNUSED)));
}

#[test]
fn a_verdict_is_read_as_a_whole_and_without_a_copy() {
    let answer =
        |number: u8, len: u32, reason: &[u8]| [&[number][..], &len.to_le_bytes(), reason].concat();
    for (number, reason) in [(0, &b"pending"[..]), (1, b""), (3, b"no \0 disk")] {
        let whole = answer(number, reason.len() as u32, reason);
        let (read, why) = host::verdict(&whole).unwrap();
        assert_eq!((read, why), (number, reason));
        // It is the answer itself, so to look at one takes no memory.
        assert_eq!(why.as_ptr(), whole[5..].as_ptr());
        for len in 0..whole.len() {
            assert_eq!(host::verdict(&whole[..len]), None, "{len}");
        }
    }
    // More or less than it says.
    for len in [0, 6, 8, u32::MAX] {
        assert_eq!(host::verdict(&answer(1, len, b"because")), None, "{len}");
    }
}

#[test]
fn only_the_host_can_tell_whose_commit_it_was() {
    let own = Submission {
        epoch: 3,
        artifact: [1; 32],
    };
    // Whether it is final, and whether the host was asked for the state, and again.
    let ask = |why, state: Result<_, &'static str>, again| {
        let (states, commits) = (Cell::new(0), Cell::new(0));
        let is_final = host::is_committed(
            &own,
            why,
            || {
                states.set(states.get() + 1);
                state
            },
            || {
                commits.set(commits.get() + 1);
                again
            },
        );
        (is_final, states.get(), commits.get())
    };
    let same = Ok((3, Some([1; 32])));
    // Only the answer was lost: the host agrees again.
    assert_eq!(ask(None, same, Ok(())), (Ok(Some(true)), 1, 1));
    // Another source has made the same executable, and that one was accepted.
    let other = Err(Some(ALREADY_COMMITTED));
    assert_eq!(ask(None, same, other), (Ok(Some(false)), 1, 1));
    // The host has said so already. That the executable is the same does not matter.
    for why in [ALREADY_COMMITTED, STALE_EPOCH] {
        assert_eq!(ask(Some(why), same, Ok(())), (Ok(Some(false)), 0, 0));
    }
    // Nobody can tell.
    for again in [Err(None), Err(Some(STALE_EPOCH)), Err(Some(5))] {
        assert_eq!(ask(None, same, again), (Ok(None), 1, 1));
    }
    assert_eq!(ask(None, Err("lost"), Ok(())), (Err("lost"), 1, 0));
    // Something else, or nothing, was accepted in the same epoch.
    for accepted in [None, Some([2; 32])] {
        assert_eq!(
            ask(None, Ok((3, accepted)), Ok(())),
            (Ok(Some(false)), 1, 0)
        );
        // In another one, that says nothing about the last one.
        assert_eq!(ask(None, Ok((4, accepted)), Ok(())), (Ok(None), 1, 0));
    }
}
