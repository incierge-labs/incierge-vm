// SPDX-License-Identifier: Apache-2.0
//! Makes instructions of the tree.
//!
//! The value of every expression gets into `X0`. While another one is computed, it waits on
//! the stack. That is not fast, but there is nothing to get wrong about registers.

use alloc::borrow::ToOwned;
use alloc::vec::Vec;

use super::Error;
use super::tree::{Binary, Expr, Function, Initial, Place, Program, Statement, Type, Unary, Value};

/// Where the code starts in memory. The file starts there, too.
pub const BASE: u64 = 0x40_0000;
pub const PAGE: u64 = 4096;
/// Conditional branches reach 1 MiB.
const MAX_WORDS: usize = (1 << 20) / 4 - 64;

/// What variables can take in the file. The compiler has all of it in its memory, of which it
/// gets little.
const MAX_DATA: u64 = 1 << 20;

/// What the file consists of.
pub struct Code {
    pub text: Vec<u32>,
    pub texts: Vec<u8>,
    pub texts_at: u64,
    pub data: Vec<u8>,
    pub data_at: u64,
    /// After the data, for variables that start with zero.
    pub zeros: u64,
}

/// Addresses that are only known at the end.
#[derive(Clone, Copy)]
enum Target {
    Text(usize),
    Global(usize),
}

#[derive(Clone, Copy)]
struct Label(usize);

struct Emitter<'a> {
    program: &'a Program,
    text: Vec<u32>,
    labels: Vec<Option<usize>>,
    /// Branches, and where they go.
    branches: Vec<(usize, Label)>,
    /// Pairs of instructions that load an address.
    addresses: Vec<(usize, Target)>,
    functions: Vec<Label>,
    /// Where the current function ends, and where `break` and `continue` go.
    end: Label,
    loops: Vec<(Label, Label)>,
}

/// Instructions, with all of their registers unless they are parameters.
mod a64 {
    pub const PUSH_X0: u32 = 0xf81f_0fe0;
    pub const SAVE_FRAME: u32 = 0xa9bf_7bfd;
    pub const SET_FRAME: u32 = 0x9100_03fd;
    pub const DROP_FRAME: u32 = 0x9100_03bf;
    pub const RESTORE_FRAME: u32 = 0xa8c1_7bfd;
    pub const RETURN: u32 = 0xd65f_03c0;
    pub const SVC: u32 = 0xd400_0001;
    pub const BREAK: u32 = 0xd420_0020;
    pub const BRANCH: u32 = 0x1400_0000;
    pub const CALL: u32 = 0x9400_0000;
    /// For `X0`.
    pub const BRANCH_ZERO: u32 = 0xb400_0000;
    pub const BRANCH_NOT_ZERO: u32 = 0xb500_0000;
    pub const COMPARE_ZERO: u32 = 0xf100_001f;
    pub const NEGATE: u32 = 0xcb00_03e0;
    pub const INVERT: u32 = 0xaa20_03e0;
    pub const LOW_BYTE: u32 = 0x9240_1c00;
    /// `SUB X0, X29, X0`.
    pub const BELOW_FRAME: u32 = 0xcb00_03a0;
    /// `SUB SP, SP, X0`.
    pub const GROW_STACK: u32 = 0xcb20_63ff;

    /// Load an 8-byte value that is on the stack.
    pub const fn pop(to: u32) -> u32 {
        0xf841_07e0 | to
    }

    pub const fn load(to: u32, address: u32, is_byte: bool) -> u32 {
        let load = if is_byte { 0x3940_0000 } else { 0xf940_0000 };
        load | address << 5 | to
    }

    pub const fn store(from: u32, address: u32, is_byte: bool) -> u32 {
        let store = if is_byte { 0x3900_0000 } else { 0xf900_0000 };
        store | address << 5 | from
    }

    pub const fn copy(to: u32, from: u32) -> u32 {
        0xaa00_03e0 | from << 16 | to
    }

    /// `X0 = X1 op X0`.
    pub const fn operation(code: u32) -> u32 {
        code | 1 << 5
    }

    /// `X0` is one if the condition is true, and else zero.
    pub const fn set_if(condition: u32) -> u32 {
        0x9a9f_07e0 | (condition ^ 1) << 12
    }

    /// Four parts of 16 bits, and then the rest.
    pub const fn move_part(to: u32, value: u64, part: u32, is_first: bool) -> u32 {
        let code = if is_first { 0xd280_0000 } else { 0xf280_0000 };
        code | part << 21 | ((value >> (16 * part)) as u32 & 0xffff) << 5 | to
    }
}

pub fn emit(program: &Program) -> Result<Code, Error> {
    let mut emitter = Emitter {
        program,
        text: Vec::new(),
        labels: Vec::new(),
        branches: Vec::new(),
        addresses: Vec::new(),
        functions: Vec::new(),
        end: Label(0),
        loops: Vec::new(),
    };
    for _ in &program.functions {
        let label = emitter.label();
        emitter.functions.push(label);
    }
    // The first function gets what the kernel has passed. It is not to return.
    emitter.branch(a64::CALL, emitter.functions[program.start]);
    emitter.put(a64::BREAK);
    for (n, function) in program.functions.iter().enumerate() {
        emitter.bind(emitter.functions[n]);
        emitter.function(function);
        if emitter.text.len() > MAX_WORDS {
            return Err(Error {
                file: function.file,
                line: function.line,
                message: "the program is too large".to_owned(),
            });
        }
    }
    emitter.finish()
}

impl Emitter<'_> {
    fn put(&mut self, instruction: u32) {
        self.text.push(instruction);
    }

    fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.text.len());
    }

    fn branch(&mut self, instruction: u32, to: Label) {
        self.branches.push((self.text.len(), to));
        self.put(instruction);
    }

    fn number(&mut self, to: u32, value: u64) {
        let mut is_first = true;
        for part in 0..4 {
            if value >> (16 * part) & 0xffff != 0 {
                self.put(a64::move_part(to, value, part, is_first));
                is_first = false;
            }
        }
        if is_first {
            self.put(a64::move_part(to, 0, 0, true));
        }
    }

    fn function(&mut self, function: &Function) {
        let Some(body) = &function.body else { return };
        self.end = self.label();
        self.put(a64::SAVE_FRAME);
        self.put(a64::SET_FRAME);
        // The parameters are in registers that this needs.
        for n in 0..body.parameters.len() as u32 {
            self.put(a64::copy(9 + n, n));
        }
        self.number(0, body.frame.next_multiple_of(16));
        self.put(a64::GROW_STACK);
        for ((n, &place), ty) in (0..).zip(&body.parameters).zip(&function.parameters) {
            self.place(&Place::Local(place));
            self.put(a64::store(9 + n, 0, *ty == Type::Char));
        }
        self.statement(&body.statement);
        // What a function returns that does not say what.
        self.number(0, 0);
        self.bind(self.end);
        self.put(a64::DROP_FRAME);
        self.put(a64::RESTORE_FRAME);
        self.put(a64::RETURN);
    }

    fn statement(&mut self, statement: &Statement) {
        match statement {
            Statement::Expr(value) => self.expr(value),
            Statement::Block(statements) => statements.iter().for_each(|s| self.statement(s)),
            Statement::If(condition, then, otherwise) => {
                let (other, end) = (self.label(), self.label());
                self.expr(condition);
                self.branch(a64::BRANCH_ZERO, other);
                self.statement(then);
                if let Some(otherwise) = otherwise {
                    self.branch(a64::BRANCH, end);
                    self.bind(other);
                    self.statement(otherwise);
                } else {
                    self.bind(other);
                }
                self.bind(end);
            }
            Statement::Loop(condition, step, body) => {
                let (start, next, end) = (self.label(), self.label(), self.label());
                self.bind(start);
                if let Some(condition) = condition {
                    self.expr(condition);
                    self.branch(a64::BRANCH_ZERO, end);
                }
                self.loops.push((end, next));
                self.statement(body);
                self.loops.pop();
                self.bind(next);
                if let Some(step) = step {
                    self.expr(step);
                }
                self.branch(a64::BRANCH, start);
                self.bind(end);
            }
            Statement::Until(condition, body) => {
                let (start, next, end) = (self.label(), self.label(), self.label());
                self.bind(start);
                self.loops.push((end, next));
                self.statement(body);
                self.loops.pop();
                self.bind(next);
                self.expr(condition);
                self.branch(a64::BRANCH_NOT_ZERO, start);
                self.bind(end);
            }
            Statement::Return(value) => {
                if let Some(value) = value {
                    self.expr(value);
                }
                self.branch(a64::BRANCH, self.end);
            }
            Statement::Break | Statement::Continue => {
                // The parser has made sure that there is a loop.
                if let Some(&(end, next)) = self.loops.last() {
                    let is_break = matches!(statement, Statement::Break);
                    self.branch(a64::BRANCH, if is_break { end } else { next });
                }
            }
        }
    }

    /// The address of a place.
    fn place(&mut self, place: &Place) {
        let target = match place {
            Place::At(address) => return self.expr(address),
            Place::Local(below) => {
                self.number(0, *below);
                return self.put(a64::BELOW_FRAME);
            }
            Place::Global(index) => Target::Global(*index),
            Place::Text(index) => Target::Text(*index),
        };
        self.addresses.push((self.text.len(), target));
        self.put(0);
        self.put(0);
    }

    /// Compute `first` and `second`, into `X1` and `X0`.
    fn two(&mut self, first: &Expr, second: &Expr) {
        self.expr(first);
        self.put(a64::PUSH_X0);
        self.expr(second);
        self.put(a64::pop(1));
    }

    fn expr(&mut self, e: &Expr) {
        let is_byte = e.ty == Type::Char;
        match &e.value {
            Value::Number(value) => self.number(0, value.cast_unsigned()),
            Value::Load(place) => {
                self.place(place);
                self.put(a64::load(0, 0, is_byte));
            }
            Value::Address(place) => self.place(place),
            Value::Unary(operation, value) => {
                self.expr(value);
                match operation {
                    Unary::Negate => self.put(a64::NEGATE),
                    Unary::Complement => self.put(a64::INVERT),
                    Unary::Not => {
                        self.put(a64::COMPARE_ZERO);
                        self.put(a64::set_if(0));
                    }
                }
            }
            Value::Binary(operation, first, second) => {
                self.two(first, second);
                self.binary(*operation);
            }
            Value::Both(first, second) => self.lazy(first, second, a64::BRANCH_ZERO),
            Value::Either(first, second) => self.lazy(first, second, a64::BRANCH_NOT_ZERO),
            Value::Choice(condition, first, second) => {
                let (other, end) = (self.label(), self.label());
                self.expr(condition);
                self.branch(a64::BRANCH_ZERO, other);
                self.expr(first);
                self.branch(a64::BRANCH, end);
                self.bind(other);
                self.expr(second);
                self.bind(end);
            }
            Value::Assign(place, value) => {
                self.place(place);
                self.put(a64::PUSH_X0);
                self.expr(value);
                self.put(a64::pop(1));
                self.put(a64::store(0, 1, is_byte));
            }
            Value::Update {
                place,
                operation,
                value,
                is_before,
            } => {
                self.place(place);
                self.put(a64::PUSH_X0);
                self.expr(value);
                // The value is computed before the place is looked at, as that may change it.
                self.put(a64::load(9, 31, false));
                self.put(a64::load(1, 9, is_byte));
                if *is_before {
                    self.put(a64::PUSH_X0 | 1);
                }
                self.binary(*operation);
                if is_byte {
                    self.put(a64::LOW_BYTE);
                }
                if *is_before {
                    self.put(a64::pop(1));
                }
                self.put(a64::pop(9));
                self.put(a64::store(0, 9, is_byte));
                if *is_before {
                    self.put(a64::copy(0, 1));
                }
            }
            Value::Call(function, values) => {
                self.registers(values);
                self.branch(a64::CALL, self.functions[*function]);
            }
            Value::System(values) => {
                self.registers(values);
                // The number belongs into `X8`, and everything else one register lower.
                self.put(a64::copy(8, 0));
                for n in 1..values.len() as u32 {
                    self.put(a64::copy(n - 1, n));
                }
                self.put(a64::SVC);
            }
            Value::Then(first, second) => {
                self.expr(first);
                self.expr(second);
            }
            Value::Cast(value) => self.expr(value),
            Value::Truncate(value) => {
                self.expr(value);
                self.put(a64::LOW_BYTE);
            }
        }
    }

    fn registers(&mut self, values: &[Expr]) {
        for value in values {
            self.expr(value);
            self.put(a64::PUSH_X0);
        }
        for n in (0..values.len() as u32).rev() {
            self.put(a64::pop(n));
        }
    }

    /// Leave `second` out if `skip` branches after `first`.
    fn lazy(&mut self, first: &Expr, second: &Expr, skip: u32) {
        let end = self.label();
        self.expr(first);
        self.branch(skip, end);
        self.expr(second);
        self.bind(end);
        self.put(a64::COMPARE_ZERO);
        self.put(a64::set_if(1));
    }

    /// `X0 = X1 op X0`.
    fn binary(&mut self, operation: Binary) {
        let condition = match operation {
            Binary::Add => return self.put(a64::operation(0x8b00_0000)),
            Binary::Subtract => return self.put(a64::operation(0xcb00_0000)),
            Binary::Multiply => return self.put(a64::operation(0x9b00_7c00)),
            Binary::And => return self.put(a64::operation(0x8a00_0000)),
            Binary::Or => return self.put(a64::operation(0xaa00_0000)),
            Binary::Xor => return self.put(a64::operation(0xca00_0000)),
            Binary::Left => return self.put(a64::operation(0x9ac0_2000)),
            Binary::Right => return self.put(a64::operation(0x9ac0_2800)),
            Binary::Divide | Binary::Remainder => {
                // The CPU would return zero.
                self.put(a64::BRANCH_NOT_ZERO | 2 << 5);
                self.put(a64::BREAK);
                if operation == Binary::Divide {
                    return self.put(a64::operation(0x9ac0_0c00));
                }
                // `SDIV X2, X1, X0`, `MSUB X0, X2, X0, X1`
                self.put(0x9ac0_0c22);
                return self.put(0x9b00_8440);
            }
            Binary::Equal => 0,
            Binary::NotEqual => 1,
            Binary::GreaterEqual => 10,
            Binary::Less => 11,
            Binary::Greater => 12,
            Binary::LessEqual => 13,
            Binary::AboveEqual => 2,
            Binary::Below => 3,
            Binary::Above => 8,
            Binary::BelowEqual => 9,
        };
        // `CMP X1, X0`
        self.put(0xeb00_003f);
        self.put(a64::set_if(condition));
    }

    fn finish(mut self) -> Result<Code, Error> {
        for &(at, label) in &self.branches {
            // Every label is bound by the same function that makes it.
            let to = self.labels[label.0].unwrap_or(at);
            let distance = (to as i64 - at as i64) as u32;
            let instruction = &mut self.text[at];
            *instruction |= match *instruction {
                a64::BRANCH | a64::CALL => distance & 0x3ff_ffff,
                _ => (distance & 0x7_ffff) << 5,
            };
        }

        let code_len = super::elf::CODE_AT + 4 * self.text.len() as u64;
        let texts_at = (BASE + code_len).next_multiple_of(PAGE);
        let mut texts = Vec::new();
        let mut text_addresses = Vec::new();
        for text in &self.program.texts {
            text_addresses.push(texts_at + texts.len() as u64);
            texts.extend(text);
        }

        // Variables that start with zero come last, and are not in the file. Neither are the
        // zeros at the end of the one before them, which is the one with the most.
        let data_at = (texts_at + texts.len() as u64).next_multiple_of(PAGE);
        let globals = &self.program.globals;
        let mut global_addresses = alloc::vec![0; globals.len()];
        let mut end = data_at;
        let mut data_end = data_at;
        let (zero, initialized): (Vec<usize>, Vec<usize>) =
            (0..globals.len()).partition(|&n| globals[n].initial.is_empty());
        let zeros = |&n: &usize| globals[n].ty.size() - globals[n].initial_len();
        let last = initialized.iter().copied().max_by_key(zeros);
        let others = initialized.into_iter().filter(|&n| Some(n) != last);
        for n in others.chain(last).chain(zero) {
            let global = &globals[n];
            let address = end.next_multiple_of(global.ty.align());
            global_addresses[n] = address;
            end = address + global.ty.size();
            if global.initial.is_empty() {
                continue;
            }
            data_end = address + global.initial_len();
            if data_end - data_at > MAX_DATA {
                return Err(Error {
                    file: global.file,
                    line: global.line,
                    message: "the values of the variables outside of functions are too large"
                        .to_owned(),
                });
            }
        }
        let mut data = alloc::vec![0; (data_end - data_at) as usize];
        for (address, global) in global_addresses.iter().zip(globals) {
            for &(offset, is_byte, initial) in &global.initial {
                let value = match initial {
                    Initial::Number(value) => value.cast_unsigned(),
                    Initial::Text(text, at) => text_addresses[text].wrapping_add_signed(at),
                    Initial::Global(other, at) => global_addresses[other].wrapping_add_signed(at),
                };
                let at = (address + offset - data_at) as usize;
                let len = if is_byte { 1 } else { 8 };
                data[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
            }
        }

        for &(at, target) in &self.addresses {
            let address = match target {
                Target::Text(index) => text_addresses[index],
                Target::Global(index) => global_addresses[index],
            };
            self.text[at] = a64::move_part(0, address, 0, true);
            self.text[at + 1] = a64::move_part(0, address, 1, false);
        }
        Ok(Code {
            text: self.text,
            texts,
            texts_at,
            data,
            data_at,
            zeros: end - data_end,
        })
    }
}
