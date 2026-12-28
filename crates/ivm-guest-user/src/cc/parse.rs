// SPDX-License-Identifier: Apache-2.0
//! Reads tokens, checks that they make sense, and builds the [`tree`](super::tree).

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::Error;
use super::lex::{Kind, Token, tokens};
use super::tree::{
    Binary, Body, Consts, Expr, Function, Global, Initial, Place, Program, Statement, Type, Unary,
    Value,
};

/// How deep statements and parentheses can be nested, as the stack has an end.
const MAX_NESTING: u32 = 64;
/// How deep the tree of an expression can be, which also grows from left to right.
const MAX_DEPTH: u32 = 256;
/// Of all variables of a function.
const MAX_FRAME: u64 = 128 << 10;
/// Of all others together, each rounded up to [`GLOBAL_ALIGN`].
const MAX_GLOBAL: u64 = 16 << 20;
/// No type needs more, so that rounding up covers the gaps in any order of the variables.
const GLOBAL_ALIGN: u64 = 8;
/// For how many elements an array in a function can be initialized.
const MAX_ELEMENTS: u64 = 1024;
const TOO_MANY_VALUES: &str = "too many values: put the array outside of the function";
const MAX_PARAMETERS: usize = 8;

const TYPES: [&str; 3] = ["long", "char", "void"];
const KEYWORDS: [&str; 16] = [
    "long", "char", "void", "enum", "if", "else", "while", "do", "for", "break", "continue",
    "return", "sizeof", "syscall", "const", "static",
];
/// Words of C that would mean something else than a name.
const UNSUPPORTED: [&str; 21] = [
    "int", "short", "unsigned", "signed", "float", "double", "struct", "union", "typedef",
    "switch", "case", "default", "goto", "extern", "register", "volatile", "inline", "restrict",
    "auto", "_Bool", "_Generic",
];

#[derive(Clone)]
enum Symbol {
    Local(u64, Type, Consts),
    Global(usize, Consts),
    /// With those of the result.
    Function(usize, Consts),
    Constant(i64),
}

/// What an expression stands for, before it is clear what happens to it.
enum Operand {
    Place(Place, Type, Consts),
    Value(Expr),
}

pub struct Parser {
    program: Program,
    scopes: Vec<BTreeMap<String, Symbol>>,
    file: usize,
    tokens: Vec<Token>,
    at: usize,
    nesting: u32,
    /// How many bytes the variables outside of functions take so far, in all files.
    globals: u64,
    // Of the current function.
    result: Type,
    frame: u64,
    loops: u32,
}

type Parsed<T> = Result<T, Error>;

fn number(value: i64) -> Expr {
    expr(Value::Number(value), Type::Long, 0)
}

fn expr(value: Value, ty: Type, below: u32) -> Expr {
    let depth = below + 1;
    Expr {
        value,
        ty,
        consts: 0,
        depth,
    }
}

/// `e`, if it is or was something with these `consts`. As a value, it is not const itself.
fn with_consts(e: Expr, consts: Consts) -> Expr {
    Expr {
        consts: consts & !1,
        ..e
    }
}

fn depth_of(place: &Place) -> u32 {
    match place {
        Place::At(address) => address.depth,
        _ => 0,
    }
}

/// How strongly an operator binds.
fn binary_operator(sign: &str) -> Option<(Binary, u8)> {
    Some(match sign {
        "|" => (Binary::Or, 1),
        "^" => (Binary::Xor, 2),
        "&" => (Binary::And, 3),
        "==" => (Binary::Equal, 4),
        "!=" => (Binary::NotEqual, 4),
        "<" => (Binary::Less, 5),
        "<=" => (Binary::LessEqual, 5),
        ">" => (Binary::Greater, 5),
        ">=" => (Binary::GreaterEqual, 5),
        "<<" => (Binary::Left, 6),
        ">>" => (Binary::Right, 6),
        "+" => (Binary::Add, 7),
        "-" => (Binary::Subtract, 7),
        "*" => (Binary::Multiply, 8),
        "/" => (Binary::Divide, 8),
        "%" => (Binary::Remainder, 8),
        _ => return None,
    })
}

/// The value of an operation, or `None` if it has none.
pub fn compute(operation: Binary, a: i64, b: i64) -> Option<i64> {
    let (low, high) = (a.cast_unsigned(), b.cast_unsigned());
    Some(match operation {
        Binary::Add => a.wrapping_add(b),
        Binary::Subtract => a.wrapping_sub(b),
        Binary::Multiply => a.wrapping_mul(b),
        Binary::Divide if b != 0 => a.wrapping_div(b),
        Binary::Remainder if b != 0 => a.wrapping_rem(b),
        Binary::Divide | Binary::Remainder => return None,
        Binary::And => a & b,
        Binary::Or => a | b,
        Binary::Xor => a ^ b,
        // As the CPU does.
        Binary::Left => a.wrapping_shl(b as u32),
        Binary::Right => a.wrapping_shr(b as u32),
        Binary::Equal => (a == b).into(),
        Binary::NotEqual => (a != b).into(),
        Binary::Less => (a < b).into(),
        Binary::LessEqual => (a <= b).into(),
        Binary::Greater => (a > b).into(),
        Binary::GreaterEqual => (a >= b).into(),
        Binary::Below => (low < high).into(),
        Binary::BelowEqual => (low <= high).into(),
        Binary::Above => (low > high).into(),
        Binary::AboveEqual => (low >= high).into(),
    })
}

/// The value of a constant expression.
fn fold(e: &Expr) -> Option<i64> {
    Some(match &e.value {
        Value::Number(value) => *value,
        Value::Unary(Unary::Negate, a) => fold(a)?.wrapping_neg(),
        Value::Unary(Unary::Complement, a) => !fold(a)?,
        Value::Unary(Unary::Not, a) => (fold(a)? == 0).into(),
        Value::Binary(operation, a, b) => compute(*operation, fold(a)?, fold(b)?)?,
        Value::Both(a, b) => (fold(a)? != 0 && fold(b)? != 0).into(),
        Value::Either(a, b) => (fold(a)? != 0 || fold(b)? != 0).into(),
        Value::Choice(c, a, b) => {
            if fold(c)? != 0 {
                fold(a)?
            } else {
                fold(b)?
            }
        }
        Value::Truncate(a) => fold(a)? & 0xff,
        Value::Cast(a) if e.ty.is_number() => fold(a)?,
        _ => return None,
    })
}

/// What a variable outside of functions can start with, or `None` if that is only known when
/// the program runs. As programs are at fixed addresses, those of strings and of variables
/// outside of functions are known before, and so is what is so many bytes away from them.
fn initial(e: &Expr) -> Option<Initial> {
    if let Some(value) = fold(e) {
        return Some(Initial::Number(value));
    }
    // Nothing else can have an address in it.
    if !matches!(e.ty, Type::Pointer(_)) {
        return None;
    }
    match &e.value {
        Value::Address(Place::Text(text)) => Some(Initial::Text(*text, 0)),
        Value::Address(Place::Global(index)) => Some(Initial::Global(*index, 0)),
        // Such as `&a[1]`. Nothing is loaded from there.
        Value::Address(Place::At(address)) => initial(address),
        // An address remains the same, whatever it is said to point to.
        Value::Cast(value) => initial(value),
        // The index was multiplied by the size already.
        Value::Binary(Binary::Add, a, b) => match fold(b) {
            Some(by) => Some(initial(a)?.moved(by)),
            None => Some(initial(b)?.moved(fold(a)?)),
        },
        Value::Binary(Binary::Subtract, a, b) => Some(initial(a)?.moved(fold(b)?.wrapping_neg())),
        Value::Choice(c, a, b) => initial(if fold(c)? != 0 { a } else { b }),
        _ => None,
    }
}

/// Whether this is a constant number that is zero, which can also be a null pointer.
fn is_zero(e: &Expr) -> bool {
    e.ty.is_number() && fold(e) == Some(0)
}

/// Whether this is a null pointer constant: also a zero that was cast to `void *`.
fn is_null(e: &Expr) -> bool {
    match &e.value {
        Value::Cast(value) if e.ty == Type::Void.pointer() => is_zero(value),
        _ => is_zero(e),
    }
}

impl Parser {
    pub fn new() -> Self {
        Self {
            program: Program::default(),
            scopes: vec![BTreeMap::new()],
            file: 0,
            tokens: Vec::new(),
            at: 0,
            nesting: 0,
            globals: 0,
            result: Type::Void,
            frame: 0,
            loops: 0,
        }
    }

    /// Add everything in a file.
    pub fn file(&mut self, file: usize, contents: &[u8]) -> Parsed<()> {
        self.file = file;
        let failed = |(line, message)| Error {
            file,
            line,
            message,
        };
        self.tokens = tokens(contents).map_err(failed)?;
        self.at = 0;
        while *self.kind() != Kind::End {
            self.outside()?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Parsed<Program> {
        for function in &self.program.functions {
            if function.body.is_none() {
                return Err(Error {
                    file: function.file,
                    line: function.line,
                    message: format!("the function {} has no body", function.name),
                });
            }
        }
        let functions = &self.program.functions;
        let start = functions
            .iter()
            .position(|f| f.name == "start" && f.parameters == [Type::Char.pointer(), Type::Long]);
        self.program.start = start.ok_or_else(|| Error {
            file: self.file,
            line: 1,
            message: "there is no function start(char *args, long len)".to_owned(),
        })?;
        Ok(self.program)
    }

    // Tokens.

    fn token(&self) -> &Token {
        // The last one is the end, and nothing goes past that.
        &self.tokens[self.at.min(self.tokens.len() - 1)]
    }

    fn kind(&self) -> &Kind {
        &self.token().kind
    }

    fn fail<T>(&self, message: impl Into<String>) -> Parsed<T> {
        Err(Error {
            file: self.file,
            line: self.token().line,
            message: message.into(),
        })
    }

    fn is(&self, what: &str) -> bool {
        match self.kind() {
            Kind::Sign(sign) => *sign == what,
            Kind::Name(name) => name == what,
            _ => false,
        }
    }

    fn take(&mut self, what: &str) -> bool {
        let is_it = self.is(what);
        self.at += usize::from(is_it);
        is_it
    }

    /// A string. Those next to each other are one.
    fn text(&mut self) -> Option<Vec<u8>> {
        let mut text = None;
        while let Kind::Text(more) = self.kind() {
            text.get_or_insert_with(Vec::new).extend(more);
            self.at += 1;
        }
        text
    }

    fn expect(&mut self, what: &str) -> Parsed<()> {
        if self.take(what) {
            return Ok(());
        }
        self.fail(format!("expected {what}, but there is {}", self.found()))
    }

    fn found(&self) -> String {
        match self.kind() {
            Kind::Name(name) => name.clone(),
            Kind::Number(value) => format!("{value}"),
            Kind::Text(_) => "a string".to_owned(),
            Kind::Sign(sign) => (*sign).to_owned(),
            Kind::End => "the end of the file".to_owned(),
        }
    }

    fn name(&mut self) -> Parsed<String> {
        let Kind::Name(name) = self.kind() else {
            return self.fail(format!("expected a name, but there is {}", self.found()));
        };
        let name = name.clone();
        if UNSUPPORTED.contains(&name.as_str()) {
            return self.fail(format!("{name} is not supported"));
        }
        if KEYWORDS.contains(&name.as_str()) {
            return self.fail(format!("{name} cannot be a name"));
        }
        self.at += 1;
        Ok(name)
    }

    /// One level deeper, unless that is too deep.
    fn nested<T>(&mut self, work: impl FnOnce(&mut Self) -> Parsed<T>) -> Parsed<T> {
        if self.nesting >= MAX_NESTING {
            return self.fail("this is nested too deeply");
        }
        self.nesting += 1;
        let result = work(self);
        self.nesting -= 1;
        result
    }

    // Names.

    fn look_up(&self, name: &str) -> Option<&Symbol> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    fn define(&mut self, name: String, symbol: Symbol) -> Parsed<()> {
        let last = self.scopes.len() - 1;
        if self.scopes[last].contains_key(&name) {
            return self.fail(format!("{name} is defined twice"));
        }
        self.scopes[last].insert(name, symbol);
        Ok(())
    }

    // Types and declarations.

    fn at_type(&self) -> bool {
        TYPES.iter().any(|ty| self.is(ty)) || self.is("const")
    }

    /// Whether there is a type of C that does not exist here, which deserves a better
    /// message than that there is no such name.
    fn check_supported(&self) -> Parsed<()> {
        match self.kind() {
            Kind::Name(name) if name == "int" || name == "short" => {
                self.fail(format!("{name} is not supported: use long"))
            }
            Kind::Name(name) if name == "unsigned" || name == "signed" => self.fail(format!(
                "{name} is not supported: long is signed, char is not"
            )),
            Kind::Name(name) if UNSUPPORTED.contains(&name.as_str()) => {
                self.fail(format!("{name} is not supported"))
            }
            _ => Ok(()),
        }
    }

    /// Go past `const`, however often it is there. Returns whether it is.
    fn take_const(&mut self) -> bool {
        let mut is_const = false;
        while self.take("const") {
            is_const = true;
        }
        is_const
    }

    /// The part of a type before the stars.
    fn base_type(&mut self) -> Parsed<(Type, Consts)> {
        self.check_supported()?;
        let is_const = self.take_const();
        self.check_supported()?;
        let ty = if self.take("long") {
            Type::Long
        } else if self.take("char") {
            Type::Char
        } else if self.take("void") {
            Type::Void
        } else {
            return self.fail(format!("expected a type, but there is {}", self.found()));
        };
        let is_const = self.take_const() || is_const;
        self.check_supported()?;
        Ok((ty, is_const.into()))
    }

    fn stars(&mut self, (mut ty, mut consts): (Type, Consts)) -> Parsed<(Type, Consts)> {
        let mut count = 0;
        while self.take("*") {
            ty = ty.pointer();
            consts = consts << 1 | Consts::from(self.take_const());
            count += 1;
            if count > 8 {
                return self.fail("this is nested too deeply");
            }
        }
        Ok((ty, consts))
    }

    /// The lengths after a name. The first one can be missing, and is zero then.
    fn lengths(&mut self, element: Type) -> Parsed<Type> {
        let mut lengths = Vec::new();
        while self.take("[") {
            if lengths.is_empty() && self.take("]") {
                lengths.push(0);
                continue;
            }
            let length = self.constant()?;
            if !(1..=MAX_GLOBAL as i64).contains(&length) {
                return self.fail("this is no length for an array");
            }
            self.expect("]")?;
            lengths.push(length.cast_unsigned());
        }
        if !lengths.is_empty() && element == Type::Void {
            return self.fail("nothing has the type void");
        }
        let total = lengths.iter().try_fold(element.size(), |size, &length| {
            size.checked_mul(length.max(1))
        });
        if total.is_none_or(|total| total > MAX_GLOBAL) || lengths.len() > 8 {
            return self.fail("the array is too large");
        }
        let nest = |ty, length: u64| Type::Array(Box::new(ty), length);
        Ok(lengths.into_iter().rev().fold(element, nest))
    }

    /// A type without a name, as in casts.
    fn type_name(&mut self) -> Parsed<(Type, Consts)> {
        let base = self.base_type()?;
        let (ty, consts) = self.stars(base)?;
        let ty = self.lengths(ty)?;
        if matches!(ty, Type::Array(_, 0)) {
            return self.fail("the array has no length");
        }
        Ok((ty, consts))
    }

    /// Something outside of functions.
    fn outside(&mut self) -> Parsed<()> {
        if self.take(";") {
            return Ok(());
        }
        if self.is("enum") {
            return self.constants();
        }
        // There is only one scope.
        self.take("static");
        let base = self.base_type()?;
        let mut is_first = true;
        loop {
            let (ty, consts) = self.stars(base.clone())?;
            let line = self.token().line;
            let name = self.name()?;
            if self.take("(") {
                if self.function((ty, consts), name, line, is_first)? {
                    // Nothing else can be declared together with a body.
                    return Ok(());
                }
            } else {
                let ty = self.lengths(ty)?;
                self.global((ty, consts), name, line)?;
            }
            if !self.take(",") {
                return self.expect(";");
            }
            is_first = false;
        }
    }

    fn constants(&mut self) -> Parsed<()> {
        self.expect("enum")?;
        self.expect("{")?;
        let mut next = 0;
        // As in C, there is at least one, and there can be a comma after the last one.
        loop {
            let name = self.name()?;
            if self.take("=") {
                next = self.constant()?;
            }
            self.define(name, Symbol::Constant(next))?;
            next = next.wrapping_add(1);
            if !self.take(",") || self.is("}") {
                break;
            }
        }
        self.expect("}")?;
        self.expect(";")
    }

    fn global(&mut self, (ty, consts): (Type, Consts), name: String, line: u32) -> Parsed<()> {
        if ty == Type::Void {
            return self.fail("nothing has the type void");
        }
        let has_values = self.take("=");
        // Its own values can already use the name.
        let index = self.program.globals.len();
        self.define(name, Symbol::Global(index, consts))?;
        self.program.globals.push(Global {
            ty: ty.clone(),
            line,
            file: self.file,
            initial: Vec::new(),
        });
        let mut values = Vec::new();
        let ty = if has_values {
            self.initializer(&ty, 0, u64::MAX, &mut values)?
        } else {
            ty
        };
        if matches!(ty, Type::Array(_, 0)) {
            return self.fail("the array has no length");
        }
        // Each one is at most as large as all can be, so this cannot overflow.
        let globals = self.globals + ty.size().next_multiple_of(GLOBAL_ALIGN);
        if globals > MAX_GLOBAL {
            return self.fail("the variables outside of functions are too large");
        }
        self.globals = globals;
        let mut all = Vec::new();
        for (at, ty, value) in values {
            let Some(value) = initial(&value) else {
                return self.fail("this is not known before the program runs");
            };
            all.push((at, ty == Type::Char, value));
        }
        let global = &mut self.program.globals[index];
        (global.ty, global.initial) = (ty, all);
        Ok(())
    }

    /// What follows the name of a function and `(`. After other declarations with the same
    /// type, it `can_have_body` no more. Returns whether it has one. If not, this was only a
    /// prototype, and what ends or continues the declaration is still to come.
    fn function(
        &mut self,
        (result, consts): (Type, Consts),
        name: String,
        line: u32,
        can_have_body: bool,
    ) -> Parsed<bool> {
        let mut parameters = Vec::new();
        let mut parameter_consts = Vec::new();
        let mut places = Vec::new();
        // Each one is known to those that follow, also if there is no body.
        self.frame = 0;
        self.scopes.push(BTreeMap::new());
        if self.is("void") && self.tokens[self.at + 1].kind == Kind::Sign(")") {
            self.at += 1;
        }
        while !self.is(")") {
            let base = self.base_type()?;
            let (ty, consts) = self.stars(base)?;
            let is_named = matches!(self.kind(), Kind::Name(_));
            let name = if is_named { Some(self.name()?) } else { None };
            let (ty, consts) = match self.lengths(ty)? {
                Type::Void => return self.fail("nothing has the type void"),
                Type::Array(element, _) => (element.pointer(), consts << 1),
                ty => (ty, consts),
            };
            if let Some(name) = name {
                let place = self.reserve(&ty)?;
                places.push(place);
                self.define(name, Symbol::Local(place, ty.clone(), consts))?;
            }
            parameters.push(ty);
            parameter_consts.push(consts);
            if !self.take(",") {
                break;
            }
            if self.is(")") {
                return self.fail("expected a parameter, but there is )");
            }
        }
        self.expect(")")?;
        if parameters.len() > MAX_PARAMETERS {
            return self.fail("there are at most 8 parameters");
        }
        let scope = self.scopes.pop().unwrap_or_default();

        let index = match self.scopes[0].get(&name) {
            Some(&Symbol::Function(index, known_consts)) => {
                let known = &self.program.functions[index];
                // As in C, whether the result or a parameter itself is const does not matter,
                // but what it points to does.
                let is_same = |a: Consts, b: Consts| a >> 1 == b >> 1;
                let mut pairs = known.parameter_consts.iter().zip(&parameter_consts);
                if known.result != result
                    || known.parameters != parameters
                    || !is_same(known_consts, consts)
                    || !pairs.all(|(&a, &b)| is_same(a, b))
                {
                    return self.fail(format!("{name} was declared as something else"));
                }
                index
            }
            _ => {
                let index = self.program.functions.len();
                self.define(name.clone(), Symbol::Function(index, consts))?;
                self.program.functions.push(Function {
                    name: name.clone(),
                    result: result.clone(),
                    parameters: parameters.clone(),
                    parameter_consts,
                    body: None,
                    line,
                    file: self.file,
                });
                index
            }
        };
        if !can_have_body || self.is(";") || self.is(",") {
            return Ok(false);
        }
        if self.program.functions[index].body.is_some() {
            return self.fail(format!("{name} is defined twice"));
        }
        if places.len() != parameters.len() {
            return self.fail("a parameter has no name");
        }
        (self.result, self.loops) = (result, 0);
        // As in C, the parameters are in the same scope as the outermost variables.
        self.scopes.push(scope);
        self.expect("{")?;
        let statement = self.rest_of_block()?;
        self.scopes.pop();
        let function = &mut self.program.functions[index];
        // Errors in its code are here, and not where it was declared.
        (function.file, function.line) = (self.file, line);
        function.body = Some(Body {
            statement,
            parameters: places,
            frame: self.frame,
        });
        Ok(true)
    }

    /// Room for a variable. Returns how far it is below the frame pointer.
    fn reserve(&mut self, ty: &Type) -> Parsed<u64> {
        let end = (self.frame + ty.size()).next_multiple_of(ty.align().max(1));
        if end > MAX_FRAME {
            return self.fail("the function has too many variables");
        }
        self.frame = end;
        Ok(end)
    }

    /// Whether there is a string next that has braces of its own, and maybe a comma after it.
    /// With anything else in there, such as an index, it is one of several values.
    fn is_text_in_braces(&self) -> bool {
        if !self.is("{") {
            return false;
        }
        let rest = &self.tokens[self.at + 1..];
        let is_text = |token: &&Token| matches!(token.kind, Kind::Text(_));
        let texts = rest.iter().take_while(is_text).count();
        let mut after = rest[texts..].iter().map(|token| &token.kind);
        let mut end = after.next();
        if end == Some(&Kind::Sign(",")) {
            end = after.next();
        }
        texts > 0 && end == Some(&Kind::Sign("}"))
    }

    /// The values that something starts with: offsets, types and values. Returns the type,
    /// with the length if that was not known. There can be `most` values in all, which is
    /// checked before they take up memory.
    fn initializer(
        &mut self,
        ty: &Type,
        at: u64,
        most: u64,
        values: &mut Vec<(u64, Type, Expr)>,
    ) -> Parsed<Type> {
        let Type::Array(element, length) = ty else {
            let value = self.assignment()?;
            let value = self.convert(ty, value)?;
            if values.len() as u64 >= most {
                return self.fail(TOO_MANY_VALUES);
            }
            values.push((at, ty.clone(), value));
            return Ok(ty.clone());
        };
        let max = if *length == 0 { u64::MAX } else { *length };
        let mut count = 0;
        let is_in_braces = **element == Type::Char && self.is_text_in_braces();
        self.at += usize::from(is_in_braces);
        if **element == Type::Char
            && let Some(mut text) = self.text()
        {
            // As in C, there may be no room for the zero.
            if text.len() as u64 != max {
                text.push(0);
            }
            if text.len() as u64 > max {
                return self.fail("the string is longer than the array");
            }
            if text.len() as u64 > most.saturating_sub(values.len() as u64) {
                return self.fail(TOO_MANY_VALUES);
            }
            for byte in text {
                values.push((at + count, Type::Char, number(byte.into())));
                count += 1;
            }
            if is_in_braces {
                self.take(",");
                self.expect("}")?;
            }
        } else {
            self.expect("{")?;
            while !self.is("}") {
                if count >= max {
                    return self.fail("there are more values than elements");
                }
                let place = at + count * element.size();
                self.nested(|p| p.initializer(element, place, most, values))?;
                count += 1;
                if !self.take(",") {
                    break;
                }
            }
            self.expect("}")?;
        }
        if count == 0 {
            return self.fail("there are no values");
        }
        let length = if *length == 0 { count } else { *length };
        if length.saturating_mul(element.size()) > MAX_GLOBAL {
            return self.fail("the array is too large");
        }
        Ok(Type::Array(element.clone(), length))
    }

    /// Variables in a function.
    fn variables(&mut self) -> Parsed<Statement> {
        let base = self.base_type()?;
        let mut statements = Vec::new();
        loop {
            let (ty, consts) = self.stars(base.clone())?;
            let name = self.name()?;
            if self.is("(") {
                return self.fail("functions cannot be declared in functions");
            }
            let ty = self.lengths(ty)?;
            if ty == Type::Void {
                return self.fail("nothing has the type void");
            }
            let mut values = Vec::new();
            let has_values = self.take("=");
            // Its own values can already use the name.
            let mut place = self.reserve(&ty)?;
            self.define(name.clone(), Symbol::Local(place, ty.clone(), consts))?;
            let is_open = matches!(ty, Type::Array(_, 0));
            let ty = if has_values {
                self.initializer(&ty, 0, MAX_ELEMENTS, &mut values)?
            } else {
                ty
            };
            if matches!(ty, Type::Array(_, 0)) {
                return self.fail("the array has no length");
            }
            if is_open {
                place = self.reserve(&ty)?;
                let scope = self.scopes.last_mut();
                scope.map(|s| s.insert(name, Symbol::Local(place, ty.clone(), consts)));
            }
            if has_values && let Type::Array(..) = ty {
                self.fill(&ty, &mut values)?;
            }
            for (at, ty, value) in values {
                let depth = value.depth;
                let store = Value::Assign(Place::Local(place - at), Box::new(value));
                statements.push(Statement::Expr(expr(store, ty, depth)));
            }
            if !self.take(",") {
                self.expect(";")?;
                return Ok(Statement::Block(statements));
            }
        }
    }

    /// All elements that have no value become zero.
    fn fill(&self, ty: &Type, values: &mut Vec<(u64, Type, Expr)>) -> Parsed<()> {
        let mut element = ty;
        while let Type::Array(inner, _) = element {
            element = inner;
        }
        if ty.size() / element.size() > MAX_ELEMENTS {
            return self.fail(TOO_MANY_VALUES);
        }
        let known: BTreeSet<u64> = values.iter().map(|(at, ..)| *at).collect();
        for at in (0..ty.size()).step_by(element.size() as usize) {
            if !known.contains(&at) {
                values.push((at, element.clone(), number(0)));
            }
        }
        Ok(())
    }

    // Statements.

    fn block(&mut self) -> Parsed<Statement> {
        self.expect("{")?;
        self.scopes.push(BTreeMap::new());
        let block = self.rest_of_block()?;
        self.scopes.pop();
        Ok(block)
    }

    /// What follows the opening brace, in the current scope.
    fn rest_of_block(&mut self) -> Parsed<Statement> {
        let mut statements = Vec::new();
        while !self.is("}") {
            if *self.kind() == Kind::End {
                return self.fail("a block has no end");
            }
            statements.push(self.statement(true)?);
        }
        self.at += 1;
        Ok(Statement::Block(statements))
    }

    fn statement(&mut self, can_declare: bool) -> Parsed<Statement> {
        self.nested(|p| p.any_statement(can_declare))
    }

    fn body(&mut self) -> Parsed<Box<Statement>> {
        self.loops += 1;
        let body = self.statement(false)?;
        self.loops -= 1;
        Ok(Box::new(body))
    }

    fn any_statement(&mut self, can_declare: bool) -> Parsed<Statement> {
        if self.is("{") {
            return self.block();
        }
        if self.take(";") {
            return Ok(Statement::Block(Vec::new()));
        }
        if self.at_type() {
            if !can_declare {
                return self.fail("a variable alone is of no use here");
            }
            return self.variables();
        }
        if self.take("if") {
            let condition = self.condition()?;
            let then = Box::new(self.statement(false)?);
            let otherwise = if self.take("else") {
                Some(Box::new(self.statement(false)?))
            } else {
                None
            };
            return Ok(Statement::If(condition, then, otherwise));
        }
        if self.take("while") {
            let condition = self.condition()?;
            return Ok(Statement::Loop(Some(condition), None, self.body()?));
        }
        if self.take("do") {
            let body = self.body()?;
            self.expect("while")?;
            let condition = self.condition()?;
            self.expect(";")?;
            return Ok(Statement::Until(condition, body));
        }
        if self.take("for") {
            return self.for_loop();
        }
        if self.is("break") || self.is("continue") {
            if self.loops == 0 {
                return self.fail(format!("{} is not in a loop", self.found()));
            }
            let statement = match self.is("break") {
                true => Statement::Break,
                false => Statement::Continue,
            };
            self.at += 1;
            self.expect(";")?;
            return Ok(statement);
        }
        if self.take("return") {
            let result = self.result.clone();
            if self.take(";") {
                if result != Type::Void {
                    return self.fail("the function has to return something");
                }
                return Ok(Statement::Return(None));
            }
            let value = self.expression()?;
            if result == Type::Void {
                return self.fail("the function returns nothing");
            }
            let value = self.convert(&result, value)?;
            self.expect(";")?;
            return Ok(Statement::Return(Some(value)));
        }
        let value = self.expression()?;
        self.expect(";")?;
        Ok(Statement::Expr(value))
    }

    fn for_loop(&mut self) -> Parsed<Statement> {
        self.expect("(")?;
        self.scopes.push(BTreeMap::new());
        let start = if self.take(";") {
            Statement::Block(Vec::new())
        } else if self.at_type() {
            self.variables()?
        } else {
            let value = self.expression()?;
            self.expect(";")?;
            Statement::Expr(value)
        };
        let condition = if self.is(";") {
            None
        } else {
            let value = self.expression()?;
            Some(self.truth(value)?)
        };
        self.expect(";")?;
        let step = if self.is(")") {
            None
        } else {
            Some(self.expression()?)
        };
        self.expect(")")?;
        let body = self.body()?;
        self.scopes.pop();
        let rounds = Statement::Loop(condition, step, body);
        Ok(Statement::Block(vec![start, rounds]))
    }

    fn condition(&mut self) -> Parsed<Expr> {
        self.expect("(")?;
        let value = self.expression()?;
        let value = self.truth(value)?;
        self.expect(")")?;
        Ok(value)
    }

    // Expressions.

    fn checked(&self, value: Value, ty: Type, below: u32) -> Parsed<Expr> {
        if below >= MAX_DEPTH {
            return self.fail("the expression is too long");
        }
        Ok(expr(value, ty, below))
    }

    /// Something that can be compared with zero.
    fn truth(&self, value: Expr) -> Parsed<Expr> {
        if value.ty == Type::Void {
            return self.fail("this has no value");
        }
        Ok(value)
    }

    /// `value` for something of the type `ty`.
    fn convert(&self, ty: &Type, value: Expr) -> Parsed<Expr> {
        let void = Type::Void.pointer();
        match (ty, &value.ty) {
            (_, Type::Void) => self.fail("this has no value"),
            (Type::Long, from) if from.is_number() => Ok(value),
            (Type::Char, Type::Char) => Ok(value),
            (Type::Char, Type::Long) => {
                let below = value.depth;
                self.checked(Value::Truncate(Box::new(value)), Type::Char, below)
            }
            (Type::Pointer(_), from) if ty == from || *from == void || *ty == void => {
                if from.is_number() {
                    return self.pointer_from_number(ty, value);
                }
                Ok(value)
            }
            (Type::Pointer(_), from) if from.is_number() => self.pointer_from_number(ty, value),
            (Type::Pointer(_), _) => self.fail("this is a pointer to something else"),
            _ => self.fail("a pointer is no number: use a cast"),
        }
    }

    fn pointer_from_number(&self, ty: &Type, value: Expr) -> Parsed<Expr> {
        if !is_zero(&value) {
            return self.fail("a number is no pointer: use a cast");
        }
        Ok(expr(Value::Number(0), ty.clone(), 0))
    }

    /// The value of something. Arrays become pointers to their first element.
    fn load(&self, operand: Operand) -> Parsed<Expr> {
        match operand {
            Operand::Value(value) => Ok(value),
            Operand::Place(place, Type::Array(element, _), consts) => {
                let below = depth_of(&place);
                let address = self.checked(Value::Address(place), element.pointer(), below)?;
                Ok(with_consts(address, consts << 1))
            }
            Operand::Place(_, Type::Void, _) => self.fail("nothing has the type void"),
            Operand::Place(place, ty, consts) => {
                let below = depth_of(&place);
                let value = self.checked(Value::Load(place), ty, below)?;
                Ok(with_consts(value, consts))
            }
        }
    }

    fn constant(&mut self) -> Parsed<i64> {
        let value = self.choice()?;
        match fold(&value) {
            // Such as `1 ? 0 : &x`, which is a null pointer.
            Some(_) if !value.ty.is_number() => self.fail("a pointer is no number: use a cast"),
            Some(value) => Ok(value),
            None => self.fail("this is not known before the program runs"),
        }
    }

    fn expression(&mut self) -> Parsed<Expr> {
        let value = self.assignment()?;
        self.after_comma(value)
    }

    fn after_comma(&mut self, mut value: Expr) -> Parsed<Expr> {
        while self.take(",") {
            let next = self.assignment()?;
            let (ty, below) = (next.ty.clone(), value.depth.max(next.depth));
            let consts = next.consts;
            let then = Value::Then(Box::new(value), Box::new(next));
            value = with_consts(self.checked(then, ty, below)?, consts);
        }
        Ok(value)
    }

    fn assignment(&mut self) -> Parsed<Expr> {
        self.nested(|p| {
            let left = p.choice_operand()?;
            p.assign_to(left)
        })
    }

    /// The rest of an expression that starts with `left`, up to a comma.
    fn assign_to(&mut self, left: Operand) -> Parsed<Expr> {
        let Kind::Sign(sign) = *self.kind() else {
            return self.load(left);
        };
        let operation = match sign.strip_suffix('=') {
            Some("") => None,
            Some(operation) => match binary_operator(operation) {
                // Those that end with the same sign, but compare.
                Some((operation, level)) if !matches!(level, 4 | 5) => Some(operation),
                _ => return self.load(left),
            },
            None => return self.load(left),
        };
        let Operand::Place(place, ty, consts) = left else {
            return self.fail("nothing can be assigned to this");
        };
        if let Type::Array(..) | Type::Void = ty {
            return self.fail("nothing can be assigned to this");
        }
        self.check_writable(consts)?;
        self.at += 1;
        let value = self.assignment()?;
        let result = match operation {
            None => {
                let value = self.convert(&ty, value)?;
                let below = depth_of(&place).max(value.depth);
                self.checked(Value::Assign(place, Box::new(value)), ty, below)
            }
            Some(operation) => self.update(place, ty, operation, value, false),
        };
        result.map(|e| with_consts(e, consts))
    }

    fn check_writable(&self, consts: Consts) -> Parsed<()> {
        if consts & 1 != 0 {
            return self.fail("this is const, and cannot be changed");
        }
        Ok(())
    }

    fn update(
        &self,
        place: Place,
        ty: Type,
        operation: Binary,
        value: Expr,
        is_before: bool,
    ) -> Parsed<Expr> {
        let value = match &ty {
            Type::Pointer(to) => {
                if !matches!(operation, Binary::Add | Binary::Subtract) || !value.ty.is_number() {
                    return self.fail("this cannot be done with a pointer");
                }
                self.scaled(value, to.size())?
            }
            _ if value.ty.is_number() => value,
            _ => return self.fail("a pointer is no number: use a cast"),
        };
        let below = depth_of(&place).max(value.depth);
        let update = Value::Update {
            place,
            operation,
            value: Box::new(value),
            is_before,
        };
        self.checked(update, ty, below)
    }

    fn choice(&mut self) -> Parsed<Expr> {
        let operand = self.choice_operand()?;
        self.load(operand)
    }

    fn choice_operand(&mut self) -> Parsed<Operand> {
        let condition = self.either()?;
        if !self.is("?") {
            return Ok(condition);
        }
        let condition = self.load(condition)?;
        let condition = self.truth(condition)?;
        self.at += 1;
        let first = self.nested(Self::expression)?;
        self.expect(":")?;
        let second = self.nested(Self::choice)?;
        let void = Type::Void.pointer();
        let ty = match (&first.ty, &second.ty) {
            (a, b) if a.is_number() && b.is_number() => Type::Long,
            (a, b) if a == b => a.clone(),
            (Type::Pointer(_), _) if is_null(&second) => first.ty.clone(),
            (_, Type::Pointer(_)) if is_null(&first) => second.ty.clone(),
            (Type::Pointer(_), Type::Pointer(_)) if first.ty == void || second.ty == void => void,
            _ => return self.fail("the two values have different types"),
        };
        let below = condition.depth.max(first.depth).max(second.depth);
        // It may be either.
        let consts = first.consts | second.consts;
        let value = Value::Choice(Box::new(condition), Box::new(first), Box::new(second));
        let value = self.checked(value, ty, below)?;
        Ok(Operand::Value(with_consts(value, consts)))
    }

    fn either(&mut self) -> Parsed<Operand> {
        let mut left = self.both()?;
        while self.take("||") {
            let right = self.both()?;
            left = self.lazy(left, right, Value::Either)?;
        }
        Ok(left)
    }

    fn both(&mut self) -> Parsed<Operand> {
        let mut left = self.binary(1)?;
        while self.take("&&") {
            let right = self.binary(1)?;
            left = self.lazy(left, right, Value::Both)?;
        }
        Ok(left)
    }

    fn lazy(
        &self,
        left: Operand,
        right: Operand,
        make: fn(Box<Expr>, Box<Expr>) -> Value,
    ) -> Parsed<Operand> {
        let left = self.load(left).and_then(|e| self.truth(e))?;
        let right = self.load(right).and_then(|e| self.truth(e))?;
        let below = left.depth.max(right.depth);
        let value = make(Box::new(left), Box::new(right));
        Ok(Operand::Value(self.checked(value, Type::Long, below)?))
    }

    /// Operators that bind at least as strongly as `level`.
    fn binary(&mut self, level: u8) -> Parsed<Operand> {
        let mut left = self.unary()?;
        loop {
            let Kind::Sign(sign) = *self.kind() else {
                return Ok(left);
            };
            let Some((operation, own)) = binary_operator(sign).filter(|(_, l)| *l >= level) else {
                return Ok(left);
            };
            self.at += 1;
            let right = self.binary(own + 1)?;
            let (a, b) = (self.load(left)?, self.load(right)?);
            left = Operand::Value(self.combine(operation, a, b)?);
        }
    }

    /// `value` elements of `size` bytes each, in bytes.
    fn scaled(&self, value: Expr, size: u64) -> Parsed<Expr> {
        if size == 1 {
            return Ok(value);
        }
        let below = value.depth;
        let by = Box::new(number(size.cast_signed()));
        let scaled = Value::Binary(Binary::Multiply, Box::new(value), by);
        self.checked(scaled, Type::Long, below)
    }

    fn combine(&self, operation: Binary, a: Expr, b: Expr) -> Parsed<Expr> {
        // From what it gets, as an index that was scaled is deeper than before.
        let make = |operation, a: Expr, b: Expr, ty| {
            let below = a.depth.max(b.depth);
            self.checked(
                Value::Binary(operation, Box::new(a), Box::new(b)),
                ty,
                below,
            )
        };
        let void = Type::Void.pointer();
        // A null pointer constant is equal to a pointer or not, but there is no order.
        let is_order = matches!(
            operation,
            Binary::Less | Binary::LessEqual | Binary::Greater | Binary::GreaterEqual
        );
        // Of the pointer, if there is one, for what has the same type.
        let consts = a.consts | b.consts;
        match (operation, a.ty.clone(), b.ty.clone()) {
            (_, Type::Void, _) | (_, _, Type::Void) => self.fail("this has no value"),
            (_, x, y) if x.is_number() && y.is_number() => make(operation, a, b, Type::Long),
            (Binary::Add | Binary::Subtract, Type::Pointer(to), y) if y.is_number() => {
                let b = self.scaled(b, to.size())?;
                make(operation, a, b, Type::Pointer(to)).map(|e| with_consts(e, consts))
            }
            (Binary::Add, x, Type::Pointer(to)) if x.is_number() => {
                let a = self.scaled(a, to.size())?;
                make(operation, a, b, Type::Pointer(to)).map(|e| with_consts(e, consts))
            }
            (Binary::Subtract, Type::Pointer(x), Type::Pointer(y)) if x == y => {
                let bytes = make(Binary::Subtract, a, b, Type::Long)?;
                let size = number(x.size().cast_signed());
                let below = bytes.depth;
                let count = Value::Binary(Binary::Divide, Box::new(bytes), Box::new(size));
                self.checked(count, Type::Long, below)
            }
            // Also one that was cast to `void *`, which could be compared otherwise.
            _ if is_order && (is_null(&a) || is_null(&b)) => {
                self.fail("this cannot be done with these types")
            }
            (_, x, y)
                if x == y
                    || is_zero(&a)
                    || is_zero(&b)
                    || (x == void || y == void) && !x.is_number() && !y.is_number() =>
            {
                let operation = match operation {
                    Binary::Equal | Binary::NotEqual => operation,
                    Binary::Less => Binary::Below,
                    Binary::LessEqual => Binary::BelowEqual,
                    Binary::Greater => Binary::Above,
                    Binary::GreaterEqual => Binary::AboveEqual,
                    _ => return self.fail("this cannot be done with a pointer"),
                };
                make(operation, a, b, Type::Long)
            }
            _ => self.fail("this cannot be done with these types"),
        }
    }

    /// Whether there is a type in parentheses.
    fn at_cast(&self) -> bool {
        let next = self.tokens.get(self.at + 1).map(|t| &t.kind);
        let is_type = |name: &String| TYPES.contains(&name.as_str()) || name == "const";
        self.is("(") && matches!(next, Some(Kind::Name(name)) if is_type(name))
    }

    fn unary(&mut self) -> Parsed<Operand> {
        self.nested(Self::any_unary)
    }

    fn any_unary(&mut self) -> Parsed<Operand> {
        if self.at_cast() {
            self.at += 1;
            let (ty, consts) = self.type_name()?;
            self.expect(")")?;
            let operand = self.unary()?;
            let value = self.load(operand)?;
            let value = self.cast(ty, value)?;
            return Ok(Operand::Value(with_consts(value, consts)));
        }
        if self.take("sizeof") {
            let ty = if self.at_cast() {
                self.at += 1;
                let (ty, _) = self.type_name()?;
                self.expect(")")?;
                ty
            } else {
                match self.unary()? {
                    Operand::Place(_, ty, _) => ty,
                    Operand::Value(value) => value.ty,
                }
            };
            if ty == Type::Void {
                return self.fail("nothing has the type void");
            }
            return Ok(Operand::Value(number(ty.size().cast_signed())));
        }
        for (sign, operation) in [("++", Binary::Add), ("--", Binary::Subtract)] {
            if self.take(sign) {
                let operand = self.unary()?;
                return self.step(operand, operation, false);
            }
        }
        if self.take("*") {
            let operand = self.unary()?;
            let address = self.load(operand)?;
            return self.at_address(address);
        }
        if self.take("&") {
            return match self.unary()? {
                Operand::Place(place, ty, consts) => {
                    let below = depth_of(&place);
                    let address = self.checked(Value::Address(place), ty.pointer(), below)?;
                    Ok(Operand::Value(with_consts(address, consts << 1)))
                }
                Operand::Value(_) => self.fail("this has no address"),
            };
        }
        if self.take("+") {
            let operand = self.unary()?;
            let value = self.load(operand)?;
            return match value.ty.is_number() {
                true => Ok(Operand::Value(self.cast(Type::Long, value)?)),
                false => self.fail("this is no number"),
            };
        }
        for (sign, operation) in [
            ("-", Unary::Negate),
            ("~", Unary::Complement),
            ("!", Unary::Not),
        ] {
            if self.take(sign) {
                let operand = self.unary()?;
                let value = self.load(operand)?;
                let value = self.truth(value)?;
                if operation != Unary::Not && !value.ty.is_number() {
                    return self.fail("this is no number");
                }
                let below = value.depth;
                let value = Value::Unary(operation, Box::new(value));
                return Ok(Operand::Value(self.checked(value, Type::Long, below)?));
            }
        }
        self.postfix()
    }

    fn cast(&self, ty: Type, value: Expr) -> Parsed<Expr> {
        match (&ty, &value.ty) {
            (Type::Void, _) => {}
            (_, Type::Void) => return self.fail("this has no value"),
            (Type::Array(..), _) => return self.fail("nothing can become an array"),
            (Type::Char, Type::Long | Type::Pointer(_)) => {
                let below = value.depth;
                return self.checked(Value::Truncate(Box::new(value)), Type::Char, below);
            }
            _ => {}
        }
        let below = value.depth;
        self.checked(Value::Cast(Box::new(value)), ty, below)
    }

    /// Add one, or take it away.
    fn step(&self, operand: Operand, operation: Binary, is_before: bool) -> Parsed<Operand> {
        match operand {
            Operand::Place(place, ty @ (Type::Long | Type::Char | Type::Pointer(_)), consts) => {
                self.check_writable(consts)?;
                let update = self.update(place, ty, operation, number(1), is_before)?;
                Ok(Operand::Value(with_consts(update, consts)))
            }
            _ => self.fail("nothing can be assigned to this"),
        }
    }

    fn at_address(&self, address: Expr) -> Parsed<Operand> {
        let consts = address.consts >> 1;
        match address.ty.clone() {
            Type::Pointer(to) if *to != Type::Void => {
                Ok(Operand::Place(Place::At(Box::new(address)), *to, consts))
            }
            Type::Pointer(_) => self.fail("nothing has the type void"),
            _ => self.fail("this is no pointer"),
        }
    }

    fn postfix(&mut self) -> Parsed<Operand> {
        let mut operand = self.primary()?;
        loop {
            if self.take("[") {
                let index = self.expression()?;
                self.expect("]")?;
                let base = self.load(operand)?;
                let address = self.combine(Binary::Add, base, index)?;
                operand = self.at_address(address)?;
            } else if self.take("++") {
                operand = self.step(operand, Binary::Add, true)?;
            } else if self.take("--") {
                operand = self.step(operand, Binary::Subtract, true)?;
            } else if self.is(".") || self.is("->") {
                return self.fail("struct is not supported");
            } else {
                return Ok(operand);
            }
        }
    }

    fn arguments(&mut self) -> Parsed<Vec<Expr>> {
        self.expect("(")?;
        let mut values = Vec::new();
        while !self.is(")") {
            values.push(self.assignment()?);
            if !self.take(",") {
                break;
            }
            if self.is(")") {
                return self.fail("expected an argument, but there is )");
            }
        }
        self.expect(")")?;
        Ok(values)
    }

    fn primary(&mut self) -> Parsed<Operand> {
        if self.take("(") {
            let operand = self.nested(Self::choice_operand)?;
            // Without another operator, it can still be assigned to.
            if self.take(")") {
                return Ok(operand);
            }
            let value = self.assign_to(operand)?;
            let value = self.after_comma(value)?;
            self.expect(")")?;
            return Ok(Operand::Value(value));
        }
        match self.kind().clone() {
            Kind::Number(value) => {
                self.at += 1;
                Ok(Operand::Value(number(value)))
            }
            Kind::Text(_) => {
                let mut text = self.text().unwrap_or_default();
                text.push(0);
                let ty = Type::Array(Box::new(Type::Char), text.len() as u64);
                let texts = &mut self.program.texts;
                let index = texts.iter().position(|t| *t == text).unwrap_or_else(|| {
                    texts.push(text);
                    texts.len() - 1
                });
                Ok(Operand::Place(Place::Text(index), ty, 0))
            }
            Kind::Name(name) if name == "syscall" => {
                self.at += 1;
                let arguments = self.arguments()?;
                if !(1..=7).contains(&arguments.len()) {
                    return self.fail("syscall takes a number and up to 6 arguments");
                }
                if arguments.iter().any(|a| a.ty == Type::Void) {
                    return self.fail("this has no value");
                }
                let below = arguments.iter().map(|a| a.depth).max().unwrap_or(0);
                let value = self.checked(Value::System(arguments), Type::Long, below)?;
                Ok(Operand::Value(value))
            }
            Kind::Name(_) => self.named(),
            _ => self.fail(format!("expected a value, but there is {}", self.found())),
        }
    }

    fn named(&mut self) -> Parsed<Operand> {
        let name = self.name()?;
        match self.look_up(&name).cloned() {
            None => self.fail(format!("there is no {name}")),
            Some(Symbol::Constant(value)) => Ok(Operand::Value(number(value))),
            // Where it is depends on that.
            Some(Symbol::Local(_, Type::Array(_, 0), _)) => {
                self.fail(format!("the length of {name} is not known yet"))
            }
            Some(Symbol::Local(place, ty, consts)) => {
                Ok(Operand::Place(Place::Local(place), ty, consts))
            }
            Some(Symbol::Global(index, consts)) => {
                let ty = self.program.globals[index].ty.clone();
                if let Type::Array(_, 0) = ty {
                    return self.fail(format!("the length of {name} is not known yet"));
                }
                Ok(Operand::Place(Place::Global(index), ty, consts))
            }
            Some(Symbol::Function(index, consts)) => {
                if !self.is("(") {
                    return self.fail("function pointers are not supported");
                }
                let values = self.arguments()?;
                let function = &self.program.functions[index];
                if values.len() != function.parameters.len() {
                    let count = function.parameters.len();
                    return self.fail(format!("{name} takes {count} arguments"));
                }
                let arguments = values.into_iter().zip(&function.parameters);
                let arguments = arguments.map(|(value, ty)| self.convert(ty, value));
                let arguments = arguments.collect::<Parsed<Vec<_>>>()?;
                let below = arguments.iter().map(|a| a.depth).max().unwrap_or(0);
                let ty = function.result.clone();
                let value = self.checked(Value::Call(index, arguments), ty, below)?;
                Ok(Operand::Value(with_consts(value, consts)))
            }
        }
    }
}
