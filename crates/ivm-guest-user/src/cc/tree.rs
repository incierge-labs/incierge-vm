// SPDX-License-Identifier: Apache-2.0
//! A program, after everything has been checked that is checked.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Type {
    Void,
    Long,
    Char,
    Pointer(Box<Type>),
    Array(Box<Type>, u64),
}

impl Type {
    pub fn size(&self) -> u64 {
        match self {
            // As for clang, so that `void *` can be computed with.
            Self::Void | Self::Char => 1,
            Self::Long | Self::Pointer(_) => 8,
            Self::Array(element, count) => element.size() * count,
        }
    }

    pub fn align(&self) -> u64 {
        match self {
            Self::Array(element, _) => element.align(),
            other => other.size(),
        }
    }

    pub fn pointer(self) -> Self {
        Self::Pointer(Box::new(self))
    }

    pub fn is_number(&self) -> bool {
        matches!(self, Self::Long | Self::Char)
    }
}

/// What cannot be assigned to. The lowest bit is for something itself, or the elements of an
/// array, the next one for what it points to, and so on. This is no part of [`Type`], as it
/// changes neither what fits together nor what is computed.
pub type Consts = u16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
    And,
    Or,
    Xor,
    Left,
    Right,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    /// The same for addresses, which have no sign.
    Below,
    BelowEqual,
    Above,
    AboveEqual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unary {
    Negate,
    Complement,
    Not,
}

/// Things that are somewhere in memory.
#[derive(Clone, Debug)]
pub enum Place {
    /// So many bytes below the frame pointer.
    Local(u64),
    Global(usize),
    Text(usize),
    At(Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum Value {
    Number(i64),
    /// What is there. Never an array: those become the address of their first element.
    Load(Place),
    Address(Place),
    Unary(Unary, Box<Expr>),
    Binary(Binary, Box<Expr>, Box<Expr>),
    /// The second one is only computed if it matters.
    Both(Box<Expr>, Box<Expr>),
    Either(Box<Expr>, Box<Expr>),
    Choice(Box<Expr>, Box<Expr>, Box<Expr>),
    Assign(Place, Box<Expr>),
    /// Combine what is there with a value, and store that. The result is what was there
    /// before if `is_before`, and else the new value.
    Update {
        place: Place,
        operation: Binary,
        value: Box<Expr>,
        is_before: bool,
    },
    Call(usize, Vec<Expr>),
    System(Vec<Expr>),
    Then(Box<Expr>, Box<Expr>),
    /// Only the lowest 8 bits.
    Truncate(Box<Expr>),
    /// The same, as another type.
    Cast(Box<Expr>),
}

#[derive(Clone, Debug)]
pub struct Expr {
    pub value: Value,
    pub ty: Type,
    /// The lowest bit is never set: a value is no variable.
    pub consts: Consts,
    /// How deep the tree is, which has a limit.
    pub depth: u32,
}

#[derive(Clone, Debug)]
pub enum Statement {
    Expr(Expr),
    Block(Vec<Statement>),
    If(Expr, Box<Statement>, Option<Box<Statement>>),
    /// Condition, what comes after each round, and the body.
    Loop(Option<Expr>, Option<Expr>, Box<Statement>),
    /// The condition comes after the body.
    Until(Expr, Box<Statement>),
    Return(Option<Expr>),
    Break,
    Continue,
}

#[derive(Clone, Debug)]
pub struct Function {
    pub name: String,
    pub result: Type,
    pub parameters: Vec<Type>,
    pub parameter_consts: Vec<Consts>,
    /// `None` as long as there is only a prototype.
    pub body: Option<Body>,
    pub line: u32,
    pub file: usize,
}

#[derive(Clone, Debug)]
pub struct Body {
    pub statement: Statement,
    /// Where the parameters are, below the frame pointer.
    pub parameters: Vec<u64>,
    /// How many bytes all variables need.
    pub frame: u64,
}

/// What a variable starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Initial {
    Number(i64),
    /// So many bytes after the start of a string.
    Text(usize, i64),
    /// So many bytes after the start of a variable outside of functions, wherever that will be.
    Global(usize, i64),
}

impl Initial {
    /// So many bytes further.
    pub fn moved(self, by: i64) -> Self {
        match self {
            Self::Number(value) => Self::Number(value.wrapping_add(by)),
            Self::Text(index, at) => Self::Text(index, at.wrapping_add(by)),
            Self::Global(index, at) => Self::Global(index, at.wrapping_add(by)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Global {
    pub ty: Type,
    pub line: u32,
    pub file: usize,
    /// Offsets, whether it is only one byte, and values. The rest is zero.
    pub initial: Vec<(u64, bool, Initial)>,
}

impl Global {
    /// How many bytes at the start have values. All others are zero.
    pub fn initial_len(&self) -> u64 {
        let ends = self.initial.iter();
        let ends = ends.map(|&(at, is_byte, _)| at + if is_byte { 1 } else { 8 });
        ends.max().unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Program {
    pub functions: Vec<Function>,
    pub globals: Vec<Global>,
    /// With the zeros at the end.
    pub texts: Vec<Vec<u8>>,
    pub start: usize,
}
