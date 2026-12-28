// SPDX-License-Identifier: Apache-2.0
//! The compiler that runs in the guest OS. What it makes has to do the same there, on a real
//! vCPU, as what the C compiler of the host makes of the same source does on the host.

mod common;
#[path = "common/os_host.rs"]
mod os_host;

use std::fmt::Write;
use std::process::Command;

use common::exclusive;
use ivm_guest_core::abi::Reason;
use ivm_guest_core::kernel::record::Event;
use ivm_guest_user::{cc, repair};
use ivm_vmm::OsBoot;
use os_host::{RUNTIME, run};

fn compile(source: &str) -> Result<Vec<u8>, cc::Error> {
    cc::compile(&[RUNTIME.as_bytes(), source.as_bytes()])
}

/// Exit code and output of the program in the guest.
fn in_guest(source: &str, args: &[&str]) -> (u64, String) {
    let program = compile(source).unwrap_or_else(|e| panic!("{e}\n{source}"));
    let mut boot = OsBoot::new("/bin/program", args).file("/bin/program", program);
    boot.is_quiet = true;
    let guest = run(&boot);
    let Event::Ended(ended) = guest.records()[1].event else {
        panic!("it has not ended");
    };
    assert_eq!(
        ended.reason,
        Reason::Exited as u64,
        "{ended:x?} {}",
        guest.output()
    );
    (ended.code, guest.output())
}

/// The same, made by the C compiler of the host. Its programs have another `main`, and no
/// kernel that has our calls.
fn on_host(source: &str, args: &[&str]) -> (u64, String) {
    const BEFORE: &str = r#"
        #include <stdarg.h>
        extern long write(int, const void *, unsigned long);
        extern void _exit(int) __attribute__((noreturn));
        static long guest_syscall(long number, ...) {
            va_list rest;
            va_start(rest, number);
            long a = va_arg(rest, long);
            if (number == 1) _exit(a);
            char *bytes = va_arg(rest, char *);
            long len = va_arg(rest, long);
            va_end(rest);
            return write(a, bytes, len);
        }
        #define syscall guest_syscall
        #define main guest_main
        #define exit guest_exit
        #define strlen guest_strlen
        #define strcmp guest_strcmp
        #define start guest_start
    "#;
    const AFTER: &str = r#"
        #undef main
        int main(int count, char **words) {
            static char block[4096];
            long len = 0;
            for (int n = 1; n < count; n++) {
                for (char *c = words[n]; *c; c++) block[len++] = *c;
                block[len++] = 0;
            }
            guest_start(block, len);
        }
    "#;
    let dir = tempfile::tempdir().unwrap();
    let (file, program) = (dir.path().join("program.c"), dir.path().join("program"));
    std::fs::write(&file, [BEFORE, RUNTIME, source, AFTER].concat()).unwrap();
    // Numbers wrap around, and a `char` has no sign, as in the guest.
    let flags = [
        "-O1",
        "-fwrapv",
        "-funsigned-char",
        "-fno-builtin",
        "-w",
        "-o",
    ];
    let built = Command::new("cc")
        .args(flags)
        .arg(&program)
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let ran = Command::new(program).args(args).output().unwrap();
    let code = ran.status.code().unwrap() as u64;
    (code, String::from_utf8(ran.stdout).unwrap())
}

/// Uses everything that the language has. In C, `1` and comparisons are of the type `int`,
/// which does not exist here, so what would be too large for that says that it is `long`.
const EVERYTHING: &str = r#"
enum { SIZE = 8, LAST = SIZE - 1, NEXT };
long table[SIZE] = { 5, 3, -9, 'a', 1 << 20, SIZE * 2, };
char text[] = "tab\there \"quoted\" \\ A";
char *names[3] = { "zero", "one", "two" };
long grid[3][4];
char bytes[300];
static const long limit = 1000;

long fib(long n);
long is_even(long n);
long is_odd(long n) { return n == 0 ? 0 : is_even(n - 1); }
long is_even(long n) { return n == 0 ? 1 : is_odd(n - 1); }
long fib(long n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); }

long many(long a, long b, long c, long d, long e, char f, char *g, long *h) {
    *h += 1;
    return a - b * c + d / e + f + g[1] + *h;
}

void show(char *name, long value) {
    print(name); print("="); print_number(value); print("\n");
}

void sort(long *from, long count) {
    for (long i = 1; i < count; i++) {
        long value = from[i], at = i;
        while (at > 0 && from[at - 1] > value) { from[at] = from[at - 1]; at--; }
        from[at] = value;
    }
}

long calls;
long called(long result) { calls++; return result; }

long main(long argc, char **argv) {
    show("fib", fib(20));
    show("even", is_even(101));
    long counter = 5;
    show("many", many(1, 2, 3, 40, 5, 300, "xyz", &counter));
    show("counter", counter);
    sort(table, SIZE);
    for (long i = 0; i < SIZE; i++) show("table", table[i]);
    for (long y = 0; y < 3; y++) for (long x = 0; x < 4; x++) grid[y][x] = y * 10 + x;
    show("grid", grid[2][3] + *(*(grid + 1) + 2));
    show("row", &grid[2][0] - &grid[0][0]);
    print(text); print("\n");
    show("sizes", sizeof(long) * 1000000 + sizeof text * 1000 + sizeof(char *) * 100 + sizeof(grid[0]));
    char *p = names[2];
    show("characters", *p++ * 65536 + *p * 256 + p[1]);
    /* Only what is needed is computed. */
    long lazy = called(0) && called(1); lazy = lazy || called(7) || called(8);
    show("lazy", lazy * 100 + calls);
    long n = 0, total = 0;
    do { n++; if (n % 3 == 0) continue; if (n > 20) break; total += n; } while (1);
    show("total", total);
    for (;;) { if (--n < 5) break; }
    show("n", n);
    { long n = 77; n <<= 2; n ^= 0xff; n |= 1024; n &= ~1; n %= 1000; n >>= 1; show("shadow", n); }
    n *= 6; n /= 4; n -= 100;
    show("n", n);
    show("shifts", (-1000 >> 3) + (1L << 40));
    show("divisions", -7 / 2 * 100 + -7 % 3 * 10 + 7 / -2);
    bytes[5] = 511; bytes[6] = -1;
    show("bytes", bytes[5] + bytes[6] + (char)1000);
    long edge = 0x7fffffffffffffff; edge++;
    show("edge", edge);
    show("not", !5 + !0 * 2 + ~5 + -(-3) + +4);
    show("comma", (n = 3, n + 1));
    long *at = table; at += 3; at--;
    show("pointers", (at - table) * 10 + (at > table) + (at == &table[2]) + !at);
    show("limit", NEXT + LAST + limit);
    for (long i = 0; i < argc; i++) { print(argv[i]); print(","); }
    print("\n");
    return argc == 2 ? 42 : 1;
}
"#;

#[test]
fn everything_in_the_language_means_the_same_as_in_c() {
    let _guard = exclusive();
    let args = ["first", "x y"];
    let (code, output) = in_guest(EVERYTHING, &args);
    assert_eq!((code, output.clone()), on_host(EVERYTHING, &args));
    // Some of it as numbers, so that nobody has to believe another compiler.
    assert_eq!(code, 42);
    for line in [
        "fib=6765",
        "even=0",
        "lazy=102",
        "divisions=-313",
        "edge=-9223372036854775808",
    ] {
        assert!(output.lines().any(|l| l == line), "{line}: {output}");
    }
    assert!(output.contains("tab\there \"quoted\" \\ A\n"));
}

#[test]
fn initializers_mean_the_same_as_in_c() {
    let _guard = exclusive();
    let source = r#"
char x;
long plus = +1, cast = (long)1, both = (long)(char)+300;
char exact[3] = "abc", after = 'z', joined[] = "a" "b", rows[2][2] = { "cd", "e" };
long main(long argc, char **argv) {
    long y = 7;
    print_number(plus * 1000 + cast * 100 + both); print("\n");
    print_number(exact[2] * 256 + after); print("\n");
    print_number(sizeof(joined) * 1000 + joined[1]); print("\n");
    print_number(rows[0][1] * 256 + rows[1][1]); print("\n");
    {
        long x = sizeof(x), z[3] = { 4, sizeof(z), z[0] }, y = (long)&y == (long)&x;
        char own[] = "x" "yz", tight[2] = "no";
        print_number(x * 1000 + z[1] * 10 + z[2] + y); print("\n");
        print_number(sizeof(own) * 1000 + own[2] + tight[1]); print("\n");
    }
    return sizeof(x) + y;
}
"#;
    let (code, output) = in_guest(source, &[]);
    assert_eq!((code, output.clone()), on_host(source, &[]));
    assert_eq!(code, 8);
    assert_eq!(output.lines().nth(4), Some("8244"), "{output}");
}

struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(0x5851_f42d);
        (self.0 >> 33) as usize % end
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }

    /// An expression that C defines, and in which everything is `long`.
    fn expression(&mut self, depth: usize) -> String {
        if depth == 0 || self.below(8) == 0 {
            let numbers = [
                "0L",
                "1L",
                "7L",
                "255L",
                "4096L",
                "0x7fffffffffffffff",
                "(long)'z'",
                "123456789012",
            ];
            return match self.below(3) {
                0 => self.pick(&numbers).into(),
                _ => self
                    .pick(&["a", "b", "c", "g[1]", "g[a & 3]", "(long)s[b & 7]", "*p"])
                    .into(),
            };
        }
        let mut next = || self.expression(depth - 1);
        let (x, y, z) = (next(), next(), next());
        match self.below(20) {
            0 => format!("({x} / (({y} & 15) + 1))"),
            1 => format!("({x} % (({y} & 63) + 1))"),
            2 => format!("({x} << ({y} & 63))"),
            3 => format!("({x} >> ({y} & 63))"),
            4 => format!("({x} ? {y} : {z})"),
            5 => format!("(long)({x} && {y})"),
            6 => format!("(long)({x} || {y})"),
            7 => format!("(long)(char)({x})"),
            8 => format!("(long){}({x})", self.pick(&["-", "~", "!"])),
            9 => format!("f({x}, {y})"),
            10 => format!("({x}, {y})"),
            _ => {
                let operators = [
                    "+", "-", "*", "&", "|", "^", "<", "<=", ">", ">=", "==", "!=",
                ];
                format!("(long)({x} {} {y})", self.pick(&operators))
            }
        }
    }
}

#[test]
fn random_expressions_have_the_same_values_as_in_c() {
    let _guard = exclusive();
    let mut random = Random(15);
    for _ in 0..4 {
        let mut source = String::from(
            "long g[4] = { 3, -5, 1L << 33, 9 };\nchar s[8] = { 255, 128, 'k' };\n\
             long f(long x, long y) { return x * 3 - y; }\n",
        );
        const COUNT: usize = 60;
        for n in 0..COUNT {
            let expression = random.expression(5);
            writeln!(
                source,
                "long e{n}(long a, long b, long c, long *p) {{ return {expression}; }}"
            )
            .unwrap();
        }
        source += "long main(long argc, char **argv) {\n    long a = parse_number(argv[0]);\n";
        for n in 0..COUNT {
            writeln!(
                source,
                "    print_number(e{n}(a, -a * 77, a << 31, &a)); print(\"\\n\");"
            )
            .unwrap();
        }
        source += "    return 0;\n}\n";
        for args in [["0"], ["1"], ["-987654321"]] {
            let (guest, host) = (in_guest(&source, &args), on_host(&source, &args));
            assert_eq!(guest.1.lines().count(), COUNT);
            let mut lines = guest.1.lines().zip(host.1.lines()).enumerate();
            if let Some((n, (guest, host))) = lines.find(|(_, (guest, host))| guest != host) {
                let line = source.lines().nth(3 + n).unwrap();
                panic!("{args:?}: {guest}, and not {host}: {line}");
            }
            assert_eq!(guest, host);
        }
    }
}

#[test]
fn what_is_not_supported_is_an_error_that_says_where() {
    let cases = [
        ("int x;", 1, "use long"),
        ("unsigned x;", 1, "not supported"),
        ("\nstruct point { long x; };", 2, "not supported"),
        (
            "long f(long x) { switch (x) { } return 0; }",
            1,
            "not supported",
        ),
        ("long f() { goto end; }", 1, "not supported"),
        ("#include <stdio.h>\n", 1, "no preprocessor"),
        ("long f() {\n\n  return 1\n}", 4, "expected"),
        ("long f() { return x; }", 1, "there is no x"),
        ("long f() { return f(1); }", 1, "takes 0 arguments"),
        ("long f() { return; }", 1, "has to return something"),
        ("void f() { return 1; }", 1, "returns nothing"),
        ("long f() { break; }", 1, "not in a loop"),
        ("long x; long x;", 1, "defined twice"),
        ("long f(char *p) { return p; }", 1, "use a cast"),
        (
            "long f(char *p) { long *q = p; return 0; }",
            1,
            "pointer to something else",
        ),
        ("long f() { 1 = 2; }", 1, "nothing can be assigned"),
        (
            "long x = 99999999999999999999;",
            1,
            "no number of the type long",
        ),
        ("long x = 010;", 1, "octal"),
        ("char *s = \"abc", 1, "no quote"),
        ("/* never ends", 1, "comment has no end"),
        ("long f() {", 1, "no end"),
        ("long x[0];", 1, "no length"),
        ("char s[3] = \"abcd\";", 1, "longer than the array"),
        (
            "long f() { long x = 1, x = 2; return x; }",
            1,
            "defined twice",
        ),
        (
            "long f() { char x[] = { sizeof(x) }; return 0; }",
            1,
            "not known yet",
        ),
        (
            "long f() {} long x = f() + 1;",
            1,
            "before the program runs",
        ),
        ("long x[1 << 40];", 1, "no length"),
        (
            "long f(long a, long b, long c, long d, long e, long f, long g, long h, long i) { return 0; }",
            1,
            "at most 8",
        ),
    ];
    for (source, line, message) in cases {
        let error = compile(source).unwrap_err();
        assert_eq!((error.file, error.line), (1, line), "{source}: {error}");
        assert!(error.message.contains(message), "{source}: {error}");
    }
    // Without a `main`, the runtime has nothing to call.
    assert!(compile("long x;").is_err());
    let deep = format!(
        "long main(long c, char **v) {{ return {}1{}; }}",
        "(".repeat(5000),
        ")".repeat(5000)
    );
    assert!(compile(&deep).unwrap_err().message.contains("too deep"));
    let long = format!(
        "long main(long c, char **v) {{ return 1{}; }}",
        " + 1".repeat(5000)
    );
    assert!(compile(&long).unwrap_err().message.contains("too long"));
}

#[test]
fn whatever_the_source_is_the_compiler_answers_and_always_the_same() {
    let program = compile(EVERYTHING).unwrap();
    assert_eq!(program, compile(EVERYTHING).unwrap());
    // A comment is no part of a program, and a number is.
    assert_eq!(
        program,
        compile(&format!("{EVERYTHING}/* more */")).unwrap()
    );
    assert_ne!(
        program,
        compile(&EVERYTHING.replace("fib(20)", "fib(21)")).unwrap()
    );

    let mut random = Random(4);
    let (mut good, mut bad) = (0, 0);
    for _ in 0..1500 {
        let mut source = EVERYTHING.as_bytes().to_vec();
        for _ in 0..1 + random.below(3) {
            let at = random.below(source.len());
            match random.below(3) {
                0 => drop(source.remove(at)),
                1 => source[at] = b"(){}[];,*&\"'0azAZ \xff"[random.below(19)],
                _ => source.truncate(at),
            }
        }
        // It must neither panic nor take for ever.
        match cc::compile(&[RUNTIME.as_bytes(), &source]) {
            Ok(_) => good += 1,
            Err(_) => bad += 1,
        }
    }
    assert!(good > 50 && bad > 500, "{good} and {bad}");
}

#[test]
fn changes_for_a_repair_are_one_token_each() {
    let source = b"long f(long n) { return n < 10; } /* 5 < 6 */\n";
    let changes = repair::changes(source).unwrap();
    let files: Vec<_> = changes
        .iter()
        .map(|c| String::from_utf8(c.apply(source)).unwrap())
        .collect();
    let expected = ["n <= 10", "n > 10", "n >= 10", "n < 11", "n < 9"];
    assert_eq!(files.len(), expected.len());
    for (file, expected) in files.iter().zip(expected) {
        assert_eq!(
            *file,
            format!("long f(long n) {{ return {expected}; }} /* 5 < 6 */\n")
        );
    }
    assert!(repair::changes(b"\"no end").is_err());
}
