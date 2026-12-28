// SPDX-License-Identifier: Apache-2.0
//! Flattened device trees, which tell a kernel what machine it is on.
//!
//! The format is version 17 of the Devicetree Specification.

const MAGIC: u32 = 0xd00d_feed;
const VERSION: u32 = 17;
/// Of the oldest version that readers of this one can use.
const COMPATIBLE: u32 = 16;
const HEADER: usize = 40;
/// One empty entry: no memory is reserved.
const RESERVED: usize = 16;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROPERTY: u32 = 3;
const END: u32 = 9;

/// A length or an offset, as the format has it.
///
/// # Panics
/// If it does not fit into 32 bits. Cut off, it would be that of something else.
fn cell(len: usize) -> u32 {
    u32::try_from(len).expect("a device tree has less than 4 GiB")
}

/// A device tree that is being built, or one of its nodes.
#[derive(Debug, Default)]
pub struct Fdt {
    structure: Vec<u8>,
    strings: Vec<u8>,
}

impl Fdt {
    /// The tree whose root is what `root` makes of an empty node.
    ///
    /// # Panics
    /// If it does not fit into 4 GiB, which is the limit of the format.
    pub fn build(root: impl FnOnce(&mut Self)) -> Vec<u8> {
        let mut fdt = Self::default();
        fdt.node("", root);
        fdt.put(END);

        let strings_at = HEADER + RESERVED + fdt.structure.len();
        let header = [
            MAGIC,
            cell(strings_at + fdt.strings.len()),
            cell(HEADER + RESERVED),
            cell(strings_at),
            cell(HEADER),
            VERSION,
            COMPATIBLE,
            // The CPU that boots.
            0,
            cell(fdt.strings.len()),
            cell(fdt.structure.len()),
        ];
        let mut tree: Vec<u8> = header.into_iter().flat_map(u32::to_be_bytes).collect();
        tree.extend([0; RESERVED]);
        tree.extend(fdt.structure);
        tree.extend(fdt.strings);
        tree
    }

    /// Add a node, whose properties have to come before its own nodes.
    ///
    /// # Panics
    /// If a name contains a zero, here or in one of the others.
    pub fn node(&mut self, name: &str, fill: impl FnOnce(&mut Self)) {
        self.put(BEGIN_NODE);
        self.put_text(name);
        fill(self);
        self.put(END_NODE);
    }

    /// # Panics
    /// If the value does not fit into 4 GiB, or the name contains a zero.
    pub fn property(&mut self, name: &str, value: &[u8]) {
        let len = cell(value.len());
        let name = self.string(name);
        self.put(PROPERTY);
        self.put(len);
        self.put(name);
        self.structure.extend(value);
        self.align();
    }

    pub fn flag(&mut self, name: &str) {
        self.property(name, &[]);
    }

    pub fn words(&mut self, name: &str, values: &[u32]) {
        let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
        self.property(name, &bytes);
    }

    /// Addresses and sizes, of two cells each.
    pub fn longs(&mut self, name: &str, values: &[u64]) {
        let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
        self.property(name, &bytes);
    }

    /// One or more strings.
    ///
    /// # Panics
    /// If a string contains a zero.
    pub fn texts(&mut self, name: &str, values: &[&str]) {
        let mut bytes = Vec::new();
        for value in values {
            assert!(!value.contains('\0'), "strings end at the first zero");
            bytes.extend(value.bytes());
            bytes.push(0);
        }
        self.property(name, &bytes);
    }

    fn put(&mut self, word: u32) {
        self.structure.extend(word.to_be_bytes());
    }

    fn put_text(&mut self, text: &str) {
        assert!(!text.contains('\0'), "names end at the first zero");
        self.structure.extend(text.bytes());
        self.structure.push(0);
        self.align();
    }

    fn align(&mut self) {
        let len = self.structure.len().next_multiple_of(4);
        self.structure.resize(len, 0);
    }

    /// Offset of a name among the strings, where each is once.
    fn string(&mut self, name: &str) -> u32 {
        assert!(!name.contains('\0'), "names end at the first zero");
        let mut at = 0;
        for known in self.strings.split_inclusive(|&b| b == 0) {
            if known.strip_suffix(&[0]) == Some(name.as_bytes()) {
                return cell(at);
            }
            at += known.len();
        }
        self.strings.extend(name.bytes());
        self.strings.push(0);
        cell(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(bytes: &[u8], at: usize) -> usize {
        u32::from_be_bytes(*bytes[at..].first_chunk().unwrap()) as usize
    }

    fn text(bytes: &[u8]) -> &str {
        let end = bytes.iter().position(|&b| b == 0).unwrap();
        str::from_utf8(&bytes[..end]).unwrap()
    }

    /// A reader that only shares the constants with the writer.
    fn read(tree: &[u8]) -> Vec<String> {
        assert_eq!(word(tree, 0), MAGIC as usize);
        assert_eq!(word(tree, 4), tree.len());
        let strings = &tree[word(tree, 12)..];
        assert_eq!(strings.len(), word(tree, 32));
        assert!(tree[word(tree, 16)..][..16].iter().all(|&b| b == 0));
        let start = word(tree, 8);
        let structure = &tree[start..start + word(tree, 36)];
        let (mut at, mut lines, mut path) = (0, Vec::new(), Vec::new());
        loop {
            let token = word(structure, at) as u32;
            at += 4;
            match token {
                BEGIN_NODE => {
                    let name = text(&structure[at..]);
                    at += (name.len() + 1).next_multiple_of(4);
                    path.push(name);
                    lines.push(format!("{}/", path.join("/")));
                }
                END_NODE => drop(path.pop().unwrap()),
                PROPERTY => {
                    let (len, name) = (word(structure, at), word(structure, at + 4));
                    let value = &structure[at + 8..][..len];
                    at += 8 + len.next_multiple_of(4);
                    lines.push(format!("{}={value:?}", text(&strings[name..])));
                }
                END => {
                    assert!(path.is_empty() && at == structure.len());
                    return lines;
                }
                _ => panic!("token {token} at {at}"),
            }
        }
    }

    #[test]
    fn a_reader_finds_what_was_put_in() {
        let tree = Fdt::build(|root| {
            root.words("#address-cells", &[2]);
            root.node("a@1", |a| {
                a.texts("compatible", &["x", "yz"]);
                a.longs("reg", &[1 << 32]);
                a.node("b", |b| {
                    b.flag("ok");
                    b.property("reg", &[7]);
                });
            });
            root.node("c", |_| {});
        });
        assert_eq!(
            read(&tree),
            [
                "/",
                "#address-cells=[0, 0, 0, 2]",
                "/a@1/",
                "compatible=[120, 0, 121, 122, 0]",
                "reg=[0, 0, 0, 1, 0, 0, 0, 0]",
                "/a@1/b/",
                "ok=[]",
                "reg=[7]",
                "/c/",
            ]
        );
        // Names are stored once.
        let names = &tree[word(&tree, 12)..];
        assert_eq!(names, b"#address-cells\0compatible\0reg\0ok\0");
    }

    /// Found by the audit for docs/M18_CVP.md: the rest of such a name became structure.
    #[test]
    fn no_name_can_end_early() {
        let build = |node: &'static str, property: &'static str| {
            std::panic::catch_unwind(|| {
                Fdt::build(|root| root.node(node, |n| n.property(property, &[])))
            })
        };
        assert!(build("node", "property").is_ok());
        assert!(build("no\0de", "property").is_err());
        assert!(build("node", "prop\0erty").is_err());
    }

    #[test]
    fn no_length_is_cut_off() {
        let build = |len: usize| {
            // Nobody touches these zeros, so they take up no memory.
            let value = vec![0_u8; len];
            std::panic::catch_unwind(|| Fdt::build(|root| root.property("a", &value)))
        };
        assert!(build(1 << 32).is_err());
        assert_eq!(cell(u32::MAX as usize), u32::MAX);
        // Control: one that fits is there as a whole.
        assert_eq!(read(&build(3).unwrap()), ["/", "a=[0, 0, 0]"]);
    }
}
