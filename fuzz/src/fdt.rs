// SPDX-License-Identifier: Apache-2.0
//! Device trees: what is built is what an independent reader finds.

use ivm_vmm::Fdt;

use crate::Input;

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Begin(String),
    Property(String, Vec<u8>),
    End,
}

fn name(input: &mut Input) -> String {
    let len = usize::from(input.u8() % 12);
    let bytes = input.bytes(len).iter();
    bytes.map(|b| char::from(b'a' + b % 26)).collect()
}

fn fill(fdt: &mut Fdt, input: &mut Input, depth: u32, tokens: &mut Vec<Token>) {
    for _ in 0..input.u8() % 6 {
        let (name, len) = (name(input), usize::from(input.u8() % 20));
        let value = input.bytes(len);
        fdt.property(&name, value);
        tokens.push(Token::Property(name, value.to_vec()));
    }
    if depth == 0 {
        return;
    }
    for _ in 0..input.u8() % 4 {
        let name = name(input);
        tokens.push(Token::Begin(name.clone()));
        fdt.node(&name, |node| fill(node, input, depth - 1, tokens));
        tokens.push(Token::End);
    }
}

/// By the Devicetree Specification, chapter 5.
fn read(tree: &[u8]) -> Vec<Token> {
    let word = |at: usize| u32::from_be_bytes(tree[at..at + 4].try_into().unwrap()) as usize;
    let text = |at: usize| {
        let len = tree[at..].iter().position(|&b| b == 0).unwrap();
        String::from_utf8(tree[at..at + len].to_vec()).unwrap()
    };
    assert_eq!((word(0), word(4), word(20)), (0xd00d_feed, tree.len(), 17));
    let (structure, strings, reserved) = (word(8), word(12), word(16));
    assert!(tree[reserved..reserved + 16].iter().all(|&b| b == 0));
    assert!(reserved.is_multiple_of(8) && structure.is_multiple_of(4));
    assert_eq!((structure + word(36), strings + word(32)), (strings, tree.len()));
    let mut at = structure;
    let mut tokens = Vec::new();
    loop {
        at += 4;
        match word(at - 4) {
            1 => {
                let name = text(at);
                at = (at + name.len() + 1).next_multiple_of(4);
                tokens.push(Token::Begin(name));
            }
            2 => tokens.push(Token::End),
            3 => {
                let (len, name) = (word(at), word(at + 4));
                let value = tree[at + 8..at + 8 + len].to_vec();
                tokens.push(Token::Property(text(strings + name), value));
                at = (at + 8 + len).next_multiple_of(4);
            }
            9 => break,
            other => panic!("{other} is no token"),
        }
    }
    assert_eq!(at, strings);
    tokens
}

pub fn check(data: &[u8]) {
    let mut input = Input(data);
    let mut tokens = vec![Token::Begin(String::new())];
    let tree = Fdt::build(|root| fill(root, &mut input, 4, &mut tokens));
    tokens.push(Token::End);
    assert_eq!(read(&tree), tokens);
}
