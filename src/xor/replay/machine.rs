//! A small x86 / x86-64 interpreter over partly known state.
//!
//! Every byte of a register or of memory is either unknown or a constant, and
//! a constant remembers whether an XOR produced it and which file byte it
//! came from. Registers used as addresses before anything is known about them
//! become fresh symbolic bases, so a decoder writing to a heap pointer it was
//! handed still leaves its plaintext at consecutive symbolic offsets.
//!
//! Nothing here executes the sample: instructions are interpreted one at a
//! time against these values, and anything unmodelled either spoils its
//! destination (a linear replay) or ends the run (loop execution).

// Registers are 1 to 8 bytes wide and offsets are signed: narrowing a value
// to an operand's width, and reading an offset's bits as an address, is what
// the CPU does with them.
#![expect(
    clippy::cast_possible_truncation,
    reason = "operands truncate to their width as the CPU does"
)]

use iced_x86::{ConditionCode, Instruction, MemorySize, Mnemonic, OpKind, Register};
use std::collections::HashMap;

/// No file offset behind a byte.
pub(super) const NO_SOURCE: u32 = u32::MAX;

/// The symbolic base of absolute (image) addresses.
const ABSOLUTE: u32 = 0;
/// The stack pointer's base at the start of a replay.
const STACK: u32 = 1;
/// The frame pointer's base, until code derives it from the stack pointer.
const FRAME: u32 = 2;
/// Memory bytes one machine holds before further stores are dropped.
const MAX_MEMORY: usize = 1 << 16;

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;
const RBP: usize = 5;

/// One byte of machine state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Byte {
    pub(super) value: u8,
    pub(super) known: bool,
    /// An XOR of two known values contributed to this byte.
    pub(super) xored: bool,
    /// File offset of the constant this byte derives from: for an XOR, that
    /// of its destination operand.
    pub(super) source: u32,
    /// For an XOR, the file offset behind its other operand.
    pub(super) other: u32,
}

impl Byte {
    const UNKNOWN: Self = Self {
        value: 0,
        known: false,
        xored: false,
        source: NO_SOURCE,
        other: NO_SOURCE,
    };

    fn new(value: u8, source: u32) -> Self {
        Self {
            value,
            known: true,
            xored: false,
            source,
            other: NO_SOURCE,
        }
    }
}

/// An address: an offset from a symbolic base, or from zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct Pointer {
    pub(super) base: u32,
    pub(super) offset: i64,
}

impl Pointer {
    pub(super) fn add(self, n: i64) -> Self {
        Self {
            offset: self.offset.wrapping_add(n),
            ..self
        }
    }
}

/// An operand value of up to 16 bytes, or a symbolic address.
#[derive(Clone, Copy)]
struct Value {
    bytes: [Byte; 16],
    len: usize,
    pointer: Option<Pointer>,
}

impl Value {
    fn unknown(len: usize) -> Self {
        Self {
            bytes: [Byte::UNKNOWN; 16],
            len,
            pointer: None,
        }
    }

    fn number(n: u64, len: usize, xored: bool, source: u32) -> Self {
        let mut v = Self::unknown(len);
        for (i, b) in v.bytes.iter_mut().enumerate().take(len) {
            *b = Byte {
                value: if i < 8 { (n >> (8 * i)) as u8 } else { 0 },
                known: true,
                xored,
                source,
                other: NO_SOURCE,
            };
        }
        v
    }

    /// An immediate of `kind`, encoded at file offset `at`: each byte the
    /// instruction holds keeps its own offset, and sign-extended ones none.
    fn immediate(n: u64, kind: OpKind, at: u32) -> Option<Self> {
        let len = immediate_len(kind)?;
        let mut v = Self::number(n, len, false, NO_SOURCE);
        if at != NO_SOURCE {
            for (i, b) in v.bytes.iter_mut().enumerate().take(encoded_len(kind)) {
                b.source = at.saturating_add(i as u32);
            }
        }
        Some(v)
    }

    fn address(pointer: Pointer, len: usize) -> Self {
        Self {
            pointer: Some(pointer),
            ..Self::unknown(len)
        }
    }

    /// The value as an integer, with its taint and provenance.
    fn int(&self) -> Option<Int> {
        if self.pointer.is_some() || self.len > 8 {
            return None;
        }
        let mut int = Int {
            n: 0,
            xored: false,
            source: NO_SOURCE,
        };
        for (i, b) in self.bytes.iter().enumerate().take(self.len) {
            if !b.known {
                return None;
            }
            int.n |= u64::from(b.value) << (8 * i);
            int.xored |= b.xored;
            if int.source == NO_SOURCE {
                int.source = b.source;
            }
        }
        Some(int)
    }

    /// The value extended or truncated to `len` bytes.
    fn resize(mut self, len: usize, signed: bool) -> Self {
        if self.pointer.is_some() {
            return if len == self.len {
                self
            } else {
                Self::unknown(len)
            };
        }
        if len > self.len {
            let top = self.bytes[self.len - 1];
            let fill = if !signed {
                Byte::new(0, NO_SOURCE)
            } else if top.known {
                Byte::new(if top.value & 0x80 == 0 { 0 } else { 0xff }, NO_SOURCE)
            } else {
                Byte::UNKNOWN
            };
            for b in &mut self.bytes[self.len..len] {
                *b = fill;
            }
        }
        self.len = len;
        self
    }
}

#[derive(Clone, Copy)]
struct Int {
    n: u64,
    xored: bool,
    source: u32,
}

impl Int {
    /// Taint and provenance of a result computed from `self` and `other`.
    fn with(self, other: Self, n: u64) -> Self {
        Self {
            n,
            xored: self.xored || other.xored,
            source: if other.source == NO_SOURCE {
                self.source
            } else {
                other.source
            },
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Flags {
    zero: Option<bool>,
    carry: Option<bool>,
    sign: Option<bool>,
    overflow: Option<bool>,
}

impl Flags {
    fn test(self, cc: ConditionCode) -> Option<bool> {
        use ConditionCode as C;
        Some(match cc {
            C::o => self.overflow?,
            C::no => !self.overflow?,
            C::b => self.carry?,
            C::ae => !self.carry?,
            C::e => self.zero?,
            C::ne => !self.zero?,
            C::be => self.carry? || self.zero?,
            C::a => !self.carry? && !self.zero?,
            C::s => self.sign?,
            C::ns => !self.sign?,
            C::l => self.sign? != self.overflow?,
            C::ge => self.sign? == self.overflow?,
            C::le => self.zero? || self.sign? != self.overflow?,
            C::g => !self.zero? && self.sign? == self.overflow?,
            C::p | C::np | C::None => return None,
        })
    }
}

/// The mapped image absolute addresses read from.
pub(super) trait Memory {
    /// The file byte mapped at `va`, with its file offset.
    fn byte(&self, va: u64) -> Option<(u8, u32)>;
}

/// Where control goes after one instruction.
pub(super) enum Flow {
    Next,
    Jump(u64),
    Call,
    Return,
    /// An unmodelled instruction, or a branch on unknown flags.
    Stop,
}

/// Interpreter state.
#[derive(Clone)]
pub(super) struct Machine {
    /// Pointer width in bytes: 4 or 8.
    width: usize,
    gpr: [[Byte; 8]; 16],
    pointers: [Option<Pointer>; 16],
    xmm: [[Byte; 16]; 16],
    memory: HashMap<Pointer, Byte>,
    /// Addresses spilled to memory.
    spills: HashMap<Pointer, Pointer>,
    flags: Flags,
    next_symbol: u32,
    /// XOR-derived bytes stored since the log was last taken.
    pub(super) written: Vec<Pointer>,
    /// A XOR read an unknown byte since the flag was last cleared.
    pub(super) starved: bool,
}

impl Machine {
    pub(super) fn new(bits: u32) -> Self {
        let width = bits as usize / 8;
        let mut pointers = [None; 16];
        pointers[RSP] = Some(Pointer {
            base: STACK,
            offset: 0,
        });
        pointers[RBP] = Some(Pointer {
            base: FRAME,
            offset: 0,
        });
        Self {
            width,
            gpr: [[Byte::UNKNOWN; 8]; 16],
            pointers,
            xmm: [[Byte::UNKNOWN; 16]; 16],
            memory: HashMap::new(),
            spills: HashMap::new(),
            flags: Flags::default(),
            next_symbol: FRAME + 1,
            written: Vec::new(),
            starved: false,
        }
    }

    /// The byte stored at `at`, if anything is known about it.
    pub(super) fn stored(&self, at: Pointer) -> Option<Byte> {
        self.memory.get(&at).copied().filter(|b| b.known)
    }

    fn symbol(&mut self) -> Pointer {
        let base = self.next_symbol;
        self.next_symbol = self.next_symbol.wrapping_add(1).max(FRAME + 1);
        Pointer { base, offset: 0 }
    }

    fn register(&self, r: Register) -> Option<Value> {
        if let Some(i) = xmm(r) {
            let mut v = Value::unknown(16);
            v.bytes = self.xmm[i];
            return Some(v);
        }
        let (slot, start, len) = gpr(r)?;
        if let Some(p) = self.pointers[slot] {
            return Some(if start == 0 && len == self.width {
                Value::address(p, len)
            } else {
                Value::unknown(len)
            });
        }
        let mut v = Value::unknown(len);
        v.bytes[..len].copy_from_slice(&self.gpr[slot][start..start + len]);
        Some(v)
    }

    fn set_register(&mut self, r: Register, v: Value) {
        if let Some(i) = xmm(r) {
            let v = v.resize(16, false);
            self.xmm[i] = v.bytes;
            return;
        }
        let Some((slot, start, len)) = gpr(r) else {
            return;
        };
        if let Some(p) = v.pointer
            && start == 0
            && len == self.width
        {
            self.pointers[slot] = Some(p);
            self.gpr[slot] = [Byte::UNKNOWN; 8];
            return;
        }
        if self.pointers[slot].take().is_some() {
            self.gpr[slot] = [Byte::UNKNOWN; 8];
        }
        let v = if v.pointer.is_some() {
            Value::unknown(len)
        } else {
            v.resize(len, false)
        };
        self.gpr[slot][start..start + len].copy_from_slice(&v.bytes[..len]);
        // A 32-bit write clears the upper half.
        if len == 4 {
            self.gpr[slot][4..].fill(Byte::new(0, NO_SOURCE));
        }
    }

    fn spoil_register(&mut self, slot: usize) {
        self.pointers[slot] = None;
        self.gpr[slot] = [Byte::UNKNOWN; 8];
    }

    /// The effective address of `ins`'s memory operand.
    fn address(&mut self, ins: &Instruction) -> Option<Pointer> {
        if matches!(ins.segment_prefix(), Register::FS | Register::GS) {
            return None;
        }
        let displacement = ins.memory_displacement64() as i64;
        let base = ins.memory_base();
        if matches!(base, Register::RIP | Register::EIP) {
            return Some(Pointer {
                base: ABSOLUTE,
                offset: displacement,
            });
        }
        let mut at = Pointer {
            base: ABSOLUTE,
            offset: displacement,
        };
        for (r, scale) in [(base, 1), (ins.memory_index(), ins.memory_index_scale())] {
            if r == Register::None {
                continue;
            }
            let (slot, _, len) = gpr(r)?;
            let v = self.register(r)?;
            if let Some(n) = v.int() {
                let n = if len == 4 && self.width == 8 {
                    i64::from(n.n as u32)
                } else {
                    n.n as i64
                };
                at.offset = at.offset.wrapping_add(n.wrapping_mul(i64::from(scale)));
                continue;
            }
            if scale != 1 || len != self.width {
                return None;
            }
            let p = match v.pointer {
                Some(p) => p,
                // Nothing known: the register is a buffer handed in from
                // outside, so give it a name.
                None if self.gpr[slot].iter().all(|b| !b.known) => {
                    let p = self.symbol();
                    self.pointers[slot] = Some(p);
                    p
                }
                None => return None,
            };
            if at.base != ABSOLUTE {
                return None;
            }
            at = Pointer {
                base: p.base,
                offset: p.offset.wrapping_add(at.offset),
            };
        }
        if at.base == ABSOLUTE && self.width == 4 {
            at.offset = i64::from(at.offset.cast_unsigned() as u32);
        }
        Some(at)
    }

    fn load(&self, image: &dyn Memory, at: Pointer, len: usize) -> Value {
        if len == self.width
            && let Some(&p) = self.spills.get(&at)
        {
            return Value::address(p, len);
        }
        let mut v = Value::unknown(len);
        for (i, slot) in v.bytes.iter_mut().enumerate().take(len) {
            let a = at.add(i as i64);
            *slot = match self.memory.get(&a) {
                Some(&b) => b,
                None if a.base == ABSOLUTE => image
                    .byte(a.offset.cast_unsigned())
                    .map_or(Byte::UNKNOWN, |(b, source)| Byte::new(b, source)),
                None => Byte::UNKNOWN,
            };
        }
        v
    }

    fn store(&mut self, at: Pointer, v: Value) {
        self.spills.remove(&at);
        if self.memory.len() >= MAX_MEMORY {
            return;
        }
        if let Some(p) = v.pointer {
            self.spills.insert(at, p);
        }
        for (i, &b) in v.bytes.iter().enumerate().take(v.len) {
            let a = at.add(i as i64);
            if b.known && b.xored {
                self.written.push(a);
            }
            self.memory.insert(a, b);
        }
    }

    fn push(&mut self, v: Value) {
        if let Some(sp) = self.pointers[RSP] {
            let sp = sp.add(-(self.width as i64));
            self.pointers[RSP] = Some(sp);
            self.store(sp, v.resize(self.width, true));
        }
    }

    fn pop(&mut self, image: &dyn Memory) -> Value {
        match self.pointers[RSP] {
            Some(sp) => {
                let v = self.load(image, sp, self.width);
                self.pointers[RSP] = Some(sp.add(self.width as i64));
                v
            }
            None => Value::unknown(self.width),
        }
    }

    /// Operand `op` of `ins`. Immediates carry the file offset `immediate`.
    fn operand(
        &mut self,
        image: &dyn Memory,
        ins: &Instruction,
        op: u32,
        immediate: u32,
    ) -> Option<Value> {
        match ins.op_kind(op) {
            OpKind::Register => self.register(ins.op_register(op)),
            OpKind::Memory => {
                let len = memory_len(ins.memory_size())?;
                Some(match self.address(ins) {
                    Some(at) => self.load(image, at, len),
                    None => Value::unknown(len),
                })
            }
            kind => Value::immediate(ins.immediate(op), kind, immediate),
        }
    }

    fn assign(&mut self, ins: &Instruction, op: u32, v: Value) -> Option<()> {
        match ins.op_kind(op) {
            OpKind::Register => self.set_register(ins.op_register(op), v),
            OpKind::Memory => {
                let len = memory_len(ins.memory_size())?;
                if let Some(at) = self.address(ins) {
                    self.store(at, v.resize(len, false));
                }
            }
            _ => return None,
        }
        Some(())
    }

    /// Enters a callee: pushes an unknown return address.
    pub(super) fn enter_call(&mut self) {
        self.push(Value::unknown(self.width));
    }

    /// The effect of a call on the caller: volatile registers are spoiled,
    /// and the result is a buffer of its own until something else is known.
    pub(super) fn clobber_call(&mut self) {
        let volatile: &[usize] = if self.width == 8 {
            &[RAX, RCX, RDX, 8, 9, 10, 11]
        } else {
            &[RAX, RCX, RDX]
        };
        for &slot in volatile {
            self.spoil_register(slot);
        }
        self.pointers[RAX] = Some(self.symbol());
        for x in self.xmm.iter_mut().take(6) {
            *x = [Byte::UNKNOWN; 16];
        }
        self.flags = Flags::default();
    }

    /// Sets the general register holding `r` to zero if nothing is known of it.
    pub(super) fn zero_if_unknown(&mut self, r: Register) {
        if let Some((slot, ..)) = gpr(r)
            && self.pointers[slot].is_none()
            && self.gpr[slot].iter().all(|b| !b.known)
        {
            self.gpr[slot] = [Byte::new(0, NO_SOURCE); 8];
        }
    }

    /// Spoils whatever an unmodelled instruction would have written.
    pub(super) fn spoil(&mut self, ins: &Instruction) {
        self.flags = Flags::default();
        if matches!(
            ins.mnemonic(),
            Mnemonic::Mul | Mnemonic::Div | Mnemonic::Idiv | Mnemonic::Cpuid | Mnemonic::Rdtsc
        ) {
            self.spoil_register(RAX);
            self.spoil_register(RDX);
        }
        if ins.has_rep_prefix() || ins.has_repne_prefix() {
            for slot in [RAX, RCX, 6, 7] {
                self.spoil_register(slot);
            }
            return;
        }
        if ins.op_count() == 0 {
            return;
        }
        match ins.op0_kind() {
            OpKind::Register => {
                let r = ins.op0_register();
                if let Some((slot, ..)) = gpr(r) {
                    self.spoil_register(slot);
                } else if let Some(i) = xmm(r) {
                    self.xmm[i] = [Byte::UNKNOWN; 16];
                }
            }
            OpKind::Memory => {
                if let Some(len) = memory_len(ins.memory_size())
                    && let Some(at) = self.address(ins)
                {
                    self.store(at, Value::unknown(len));
                }
            }
            _ => {}
        }
    }

    /// Interprets `ins`. Immediates carry the file offset `immediate`.
    pub(super) fn step(&mut self, image: &dyn Memory, ins: &Instruction, immediate: u32) -> Flow {
        match self.execute(image, ins, immediate) {
            Some(flow) => flow,
            None => Flow::Stop,
        }
    }

    fn execute(&mut self, image: &dyn Memory, ins: &Instruction, imm: u32) -> Option<Flow> {
        use Mnemonic as M;
        let m = ins.mnemonic();
        if ins.is_jcc_short_or_near() {
            return Some(if self.flags.test(ins.condition_code())? {
                Flow::Jump(ins.near_branch_target())
            } else {
                Flow::Next
            });
        }
        match m {
            M::Nop | M::Endbr64 | M::Endbr32 | M::Pause => {}
            M::Jmp => {
                return matches!(ins.op0_kind(), OpKind::NearBranch64 | OpKind::NearBranch32)
                    .then(|| Flow::Jump(ins.near_branch_target()));
            }
            M::Call => return Some(Flow::Call),
            M::Ret => return Some(Flow::Return),
            M::Loop => {
                let counter = if self.width == 8 {
                    Register::RCX
                } else {
                    Register::ECX
                };
                let c = self.register(counter)?.int()?;
                let n = c.n.wrapping_sub(1) & mask(self.width);
                self.set_register(counter, Value::number(n, self.width, c.xored, c.source));
                return Some(if n == 0 {
                    Flow::Next
                } else {
                    Flow::Jump(ins.near_branch_target())
                });
            }
            M::Mov | M::Movzx | M::Movsx | M::Movsxd => {
                let len = self.destination_len(ins)?;
                let v = self.operand(image, ins, 1, imm)?;
                let v = v.resize(len, matches!(m, M::Movsx | M::Movsxd));
                // `mov r/m64, imm32` sign-extends.
                let v = if m == M::Mov && ins.op1_kind() == OpKind::Immediate32to64 {
                    Value::immediate(ins.immediate(1), OpKind::Immediate32to64, imm)?
                        .resize(len, true)
                } else {
                    v
                };
                self.assign(ins, 0, v)?;
            }
            M::Movdqa | M::Movdqu | M::Movaps | M::Movups | M::Movapd | M::Movupd => {
                let v = self.operand(image, ins, 1, imm)?;
                self.assign(ins, 0, v)?;
            }
            M::Movq | M::Movd => {
                let v = self.operand(image, ins, 1, imm)?;
                let len = if m == M::Movq { 8 } else { 4 };
                let v = v.resize(len, false);
                if ins.op0_kind() == OpKind::Register && xmm(ins.op0_register()).is_some() {
                    self.assign(ins, 0, v.resize(16, false))?;
                } else {
                    self.assign(ins, 0, v)?;
                }
            }
            M::Pxor | M::Xorps | M::Xorpd => {
                let a = self.operand(image, ins, 0, imm)?;
                let b = self.operand(image, ins, 1, imm)?;
                let same =
                    ins.op1_kind() == OpKind::Register && ins.op0_register() == ins.op1_register();
                let v = if same {
                    Value::number(0, 16, false, NO_SOURCE)
                } else {
                    self.xor(a, b)
                };
                self.assign(ins, 0, v)?;
            }
            M::Xor => {
                let same = ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && ins.op0_register() == ins.op1_register();
                let len = self.destination_len(ins)?;
                let v = if same {
                    Value::number(0, len, false, NO_SOURCE)
                } else {
                    let a = self.operand(image, ins, 0, imm)?;
                    let b = self.operand(image, ins, 1, imm)?.resize(len, true);
                    self.xor(a, b)
                };
                self.logic_flags(v);
                self.assign(ins, 0, v)?;
            }
            M::Add | M::Sub | M::And | M::Or | M::Adc | M::Sbb | M::Cmp | M::Test => {
                self.arithmetic(image, ins, imm)?;
            }
            M::Inc | M::Dec => {
                let a = self.operand(image, ins, 0, imm)?;
                let step: i64 = if m == M::Inc { 1 } else { -1 };
                let v = if let Some(p) = a.pointer {
                    self.flags = Flags::default();
                    Value::address(p.add(step), a.len)
                } else if let Some(x) = a.int() {
                    let n = x.n.wrapping_add(step.cast_unsigned()) & mask(a.len);
                    let sign = 1 << (8 * a.len - 1);
                    self.flags.zero = Some(n == 0);
                    self.flags.sign = Some(n & sign != 0);
                    self.flags.overflow = Some(if step > 0 { n == sign } else { x.n == sign });
                    Value::number(n, a.len, x.xored, x.source)
                } else {
                    self.flags = Flags::default();
                    Value::unknown(a.len)
                };
                self.assign(ins, 0, v)?;
            }
            M::Not | M::Neg => {
                let a = self.operand(image, ins, 0, imm)?;
                let v = match a.int() {
                    Some(x) if m == M::Not => {
                        Value::number(!x.n & mask(a.len), a.len, x.xored, x.source)
                    }
                    Some(x) => {
                        let n = x.n.wrapping_neg() & mask(a.len);
                        self.flags.carry = Some(x.n != 0);
                        self.flags.zero = Some(n == 0);
                        self.flags.sign = Some(n >> (8 * a.len - 1) & 1 != 0);
                        self.flags.overflow = Some(x.n == 1 << (8 * a.len - 1));
                        Value::number(n, a.len, x.xored, x.source)
                    }
                    None => Value::unknown(a.len),
                };
                self.assign(ins, 0, v)?;
            }
            // Obfuscated keystreams reverse byte order between rounds. Flags
            // are left alone, as the CPU leaves them.
            M::Bswap => {
                let a = self.operand(image, ins, 0, imm)?;
                let v = match a.int() {
                    Some(x) if a.len == 4 => {
                        Value::number(u64::from((x.n as u32).swap_bytes()), 4, x.xored, x.source)
                    }
                    Some(x) if a.len == 8 => Value::number(x.n.swap_bytes(), 8, x.xored, x.source),
                    _ => Value::unknown(a.len),
                };
                self.assign(ins, 0, v)?;
            }
            M::Shl | M::Shr | M::Sar | M::Rol | M::Ror => self.shift(image, ins, imm)?,
            M::Imul if ins.op_count() >= 2 => {
                let len = self.destination_len(ins)?;
                let (x, y) = (ins.op_count() - 2, ins.op_count() - 1);
                let a = self.operand(image, ins, x, imm)?.resize(len, true);
                let b = self.operand(image, ins, y, imm)?.resize(len, true);
                let v = match (a.int(), b.int()) {
                    (Some(a), Some(b)) => {
                        let r = a.with(b, a.n.wrapping_mul(b.n) & mask(len));
                        Value::number(r.n, len, r.xored, r.source)
                    }
                    _ => Value::unknown(len),
                };
                self.flags = Flags::default();
                self.assign(ins, 0, v)?;
            }
            M::Mul | M::Imul | M::Div | M::Idiv => self.wide_arithmetic(image, ins, imm)?,
            M::Lea => {
                let len = self.destination_len(ins)?;
                let v = match self.address(ins) {
                    Some(p) if p.base == ABSOLUTE => {
                        Value::number(p.offset.cast_unsigned() & mask(len), len, false, NO_SOURCE)
                    }
                    Some(p) => Value::address(p, len),
                    None => Value::unknown(len),
                };
                self.assign(ins, 0, v)?;
            }
            M::Push => {
                let v = self.operand(image, ins, 0, imm)?;
                let v = if matches!(ins.op0_kind(), OpKind::Register | OpKind::Memory) {
                    v
                } else {
                    let v = Value::immediate(ins.immediate(0), ins.op0_kind(), imm)?;
                    v.resize(self.width, true)
                };
                self.push(v);
            }
            M::Pop => {
                let v = self.pop(image);
                self.assign(ins, 0, v)?;
            }
            M::Leave => {
                let frame = self.pointers[RBP];
                self.pointers[RSP] = frame;
                let v = self.pop(image);
                let r = if self.width == 8 {
                    Register::RBP
                } else {
                    Register::EBP
                };
                self.set_register(r, v);
            }
            M::Xchg => {
                let a = self.operand(image, ins, 0, imm)?;
                let b = self.operand(image, ins, 1, imm)?;
                self.assign(ins, 0, b)?;
                self.assign(ins, 1, a)?;
            }
            M::Cdqe => {
                let v = self.register(Register::EAX)?.resize(8, true);
                self.set_register(Register::RAX, v);
            }
            M::Cdq | M::Cqo => {
                let (from, to, len) = if m == M::Cdq {
                    (Register::EAX, Register::EDX, 4)
                } else {
                    (Register::RAX, Register::RDX, 8)
                };
                let v = match self.register(from)?.int() {
                    Some(x) => {
                        let sign = x.n >> (8 * len - 1) & 1;
                        Value::number(0u64.wrapping_sub(sign) & mask(len), len, x.xored, x.source)
                    }
                    None => Value::unknown(len),
                };
                self.set_register(to, v);
            }
            _ if ins.condition_code() != ConditionCode::None => {
                // `cmovcc` and `setcc`.
                let taken = self.flags.test(ins.condition_code());
                if ins.op_count() == 2 {
                    if taken? {
                        let v = self.operand(image, ins, 1, imm)?;
                        self.assign(ins, 0, v)?;
                    }
                } else {
                    let v = taken.map_or_else(
                        || Value::unknown(1),
                        |t| Value::number(u64::from(t), 1, false, NO_SOURCE),
                    );
                    self.assign(ins, 0, v)?;
                }
            }
            _ => return None,
        }
        Some(Flow::Next)
    }

    fn destination_len(&self, ins: &Instruction) -> Option<usize> {
        match ins.op0_kind() {
            OpKind::Register => {
                let r = ins.op0_register();
                gpr(r).map(|g| g.2).or_else(|| xmm(r).map(|_| 16))
            }
            OpKind::Memory => memory_len(ins.memory_size()),
            _ => None,
        }
    }

    fn xor(&mut self, a: Value, b: Value) -> Value {
        let mut v = Value::unknown(a.len);
        if a.pointer.is_some() || b.pointer.is_some() {
            self.starved = true;
            return v;
        }
        for i in 0..a.len {
            let (x, y) = (a.bytes[i], b.bytes[i]);
            if x.known && y.known {
                v.bytes[i] = Byte {
                    value: x.value ^ y.value,
                    known: true,
                    xored: true,
                    source: x.source,
                    other: y.source,
                };
            } else {
                self.starved = true;
            }
        }
        v
    }

    fn logic_flags(&mut self, v: Value) {
        self.flags = match v.int() {
            Some(x) => Flags {
                zero: Some(x.n == 0),
                carry: Some(false),
                sign: Some(x.n >> (8 * v.len - 1) & 1 != 0),
                overflow: Some(false),
            },
            None => Flags::default(),
        };
    }

    fn arithmetic(&mut self, image: &dyn Memory, ins: &Instruction, imm: u32) -> Option<()> {
        use Mnemonic as M;
        let m = ins.mnemonic();
        let len = self.destination_len(ins)?;
        let a = self.operand(image, ins, 0, imm)?;
        let b = self.operand(image, ins, 1, imm)?.resize(len, true);
        let keep = !matches!(m, M::Cmp | M::Test);
        // Address arithmetic stays symbolic.
        if a.pointer.is_some() || b.pointer.is_some() {
            let v = match (m, a.pointer, b.pointer, a.int(), b.int()) {
                (M::Add, Some(p), None, _, Some(n)) | (M::Add, None, Some(p), Some(n), _) => {
                    self.flags = Flags::default();
                    Value::address(p.add(signed(n.n, len)), len)
                }
                (M::Sub, Some(p), None, _, Some(n)) => {
                    self.flags = Flags::default();
                    Value::address(p.add(signed(n.n, len).wrapping_neg()), len)
                }
                (M::Sub | M::Cmp, Some(p), Some(q), ..) if p.base == q.base => {
                    let (x, y) = (
                        p.offset.cast_unsigned() & mask(len),
                        q.offset.cast_unsigned() & mask(len),
                    );
                    let n = self.subtract(x, y, 0, len);
                    Value::number(n, len, false, NO_SOURCE)
                }
                _ => {
                    self.flags = Flags::default();
                    Value::unknown(len)
                }
            };
            return if keep {
                self.assign(ins, 0, v)
            } else {
                Some(())
            };
        }
        let (Some(x), Some(y)) = (a.int(), b.int()) else {
            // `and r, 0` and `or r, -1` fix the result whatever `r` held.
            let fixed = b
                .int()
                .filter(|y| (m == M::And && y.n == 0) || (m == M::Or && y.n == mask(len)));
            let v = fixed.map_or_else(
                || Value::unknown(len),
                |y| Value::number(y.n, len, false, NO_SOURCE),
            );
            self.flags = Flags::default();
            return if keep {
                self.assign(ins, 0, v)
            } else {
                Some(())
            };
        };
        let carry = if matches!(m, M::Adc | M::Sbb) {
            u64::from(self.flags.carry?)
        } else {
            0
        };
        let n = match m {
            M::Add | M::Adc => {
                let wide = u128::from(x.n) + u128::from(y.n) + u128::from(carry);
                let n = wide as u64 & mask(len);
                let sign = 8 * len - 1;
                self.flags = Flags {
                    zero: Some(n == 0),
                    carry: Some(wide > u128::from(mask(len))),
                    sign: Some(n >> sign & 1 != 0),
                    overflow: Some((!(x.n ^ y.n) & (x.n ^ n)) >> sign & 1 != 0),
                };
                n
            }
            M::Sub | M::Sbb | M::Cmp => self.subtract(x.n, y.n, carry, len),
            M::And | M::Test | M::Or => {
                let n = if m == M::Or { x.n | y.n } else { x.n & y.n };
                self.logic_flags(Value::number(n, len, false, NO_SOURCE));
                n
            }
            _ => return None,
        };
        if !keep {
            return Some(());
        }
        // `sbb r, r` spreads the carry and carries no provenance.
        let r = x.with(y, n);
        self.assign(ins, 0, Value::number(r.n, len, r.xored, r.source))
    }

    /// Sets the flags of `x - y - borrow` and returns the difference.
    fn subtract(&mut self, x: u64, y: u64, borrow: u64, len: usize) -> u64 {
        let n = x.wrapping_sub(y).wrapping_sub(borrow) & mask(len);
        let sign = 8 * len - 1;
        self.flags = Flags {
            zero: Some(n == 0),
            carry: Some(u128::from(x) < u128::from(y) + u128::from(borrow)),
            sign: Some(n >> sign & 1 != 0),
            overflow: Some(((x ^ y) & (x ^ n)) >> sign & 1 != 0),
        };
        n
    }

    fn shift(&mut self, image: &dyn Memory, ins: &Instruction, imm: u32) -> Option<()> {
        use Mnemonic as M;
        let m = ins.mnemonic();
        let len = self.destination_len(ins)?;
        let a = self.operand(image, ins, 0, imm)?;
        let by = if ins.op_count() > 1 {
            self.operand(image, ins, 1, imm)?.int()
        } else {
            None
        };
        let (Some(x), Some(by)) = (a.int(), by) else {
            self.flags = Flags::default();
            return self.assign(ins, 0, Value::unknown(len));
        };
        let bits = 8 * len as u32;
        let count = by.n as u32 & if len == 8 { 63 } else { 31 };
        if count == 0 {
            return Some(());
        }
        let n = match m {
            M::Shl => x.n.checked_shl(count).unwrap_or(0),
            M::Shr => x.n.checked_shr(count).unwrap_or(0),
            M::Sar => (signed(x.n, len) >> count.min(63)).cast_unsigned(),
            M::Rol | M::Ror => {
                let by = count % bits;
                let by = if m == M::Rol { by } else { (bits - by) % bits };
                if by == 0 {
                    x.n
                } else {
                    x.n << by | x.n >> (bits - by)
                }
            }
            _ => return None,
        } & mask(len);
        self.flags = if matches!(m, M::Rol | M::Ror) {
            Flags::default()
        } else {
            let out = if m == M::Shl {
                bits.checked_sub(count).map(|i| x.n >> i & 1 != 0)
            } else {
                Some(x.n.checked_shr(count - 1).unwrap_or(0) & 1 != 0)
            };
            Flags {
                zero: Some(n == 0),
                carry: out,
                sign: Some(n >> (bits - 1) & 1 != 0),
                overflow: None,
            }
        };
        let r = x.with(by, n);
        self.assign(ins, 0, Value::number(r.n, len, r.xored, x.source))
    }

    /// One-operand `mul`, `imul`, `div` and `idiv` on `rdx:rax`.
    fn wide_arithmetic(&mut self, image: &dyn Memory, ins: &Instruction, imm: u32) -> Option<()> {
        use Mnemonic as M;
        let m = ins.mnemonic();
        let b = self.operand(image, ins, 0, imm)?;
        let (low, high) = match b.len {
            4 => (Register::EAX, Register::EDX),
            8 => (Register::RAX, Register::RDX),
            _ => return None,
        };
        let bits = 8 * b.len as u32;
        let a = self.register(low)?.int();
        let d = self.register(high)?.int();
        self.flags = Flags::default();
        let results = (|| {
            let (a, b) = (a?, b.int()?);
            let (x, y) = (u128::from(a.n), u128::from(b.n));
            let (sx, sy) = (
                i128::from(signed(a.n, bits as usize / 8)),
                i128::from(signed(b.n, bits as usize / 8)),
            );
            let (lo, hi) = match m {
                M::Mul => (x * y, (x * y) >> bits),
                M::Imul => (
                    (sx * sy).cast_unsigned(),
                    ((sx * sy) >> bits).cast_unsigned(),
                ),
                M::Div | M::Idiv => {
                    let d = d?;
                    let n = u128::from(d.n) << bits | x;
                    if m == M::Div {
                        let q = n.checked_div(y)?;
                        if q > u128::from(mask(bits as usize / 8)) {
                            return None;
                        }
                        (q, n % y)
                    } else {
                        let shift = 128 - 2 * bits;
                        let n = ((n << shift) as i128) >> shift;
                        (
                            n.checked_div(sy)?.cast_unsigned(),
                            n.checked_rem(sy)?.cast_unsigned(),
                        )
                    }
                }
                _ => return None,
            };
            Some((a.with(b, lo as u64), a.with(b, hi as u64)))
        })();
        let len = b.len;
        for (r, v) in [(low, results.map(|r| r.0)), (high, results.map(|r| r.1))] {
            let v = v.map_or_else(
                || Value::unknown(len),
                |x| Value::number(x.n & mask(len), len, x.xored, x.source),
            );
            self.set_register(r, v);
        }
        Some(())
    }
}

fn mask(len: usize) -> u64 {
    if len >= 8 {
        u64::MAX
    } else {
        (1 << (8 * len)) - 1
    }
}

/// The low `len` bytes of `n`, sign-extended.
fn signed(n: u64, len: usize) -> i64 {
    let shift = 64 - 8 * len.min(8) as u32;
    ((n << shift) as i64) >> shift
}

/// A general register's slot, first byte and width.
fn gpr(r: Register) -> Option<(usize, usize, usize)> {
    let n = r as usize;
    let within =
        |first: Register, count: usize| n.checked_sub(first as usize).filter(|&i| i < count);
    if let Some(i) = within(Register::RAX, 16) {
        return Some((i, 0, 8));
    }
    if let Some(i) = within(Register::EAX, 16) {
        return Some((i, 0, 4));
    }
    if let Some(i) = within(Register::AX, 16) {
        return Some((i, 0, 2));
    }
    // AL CL DL BL AH CH DH BH SPL BPL SIL DIL R8L..R15L
    match within(Register::AL, 20)? {
        i @ 0..=3 => Some((i, 0, 1)),
        i @ 4..=7 => Some((i - 4, 1, 1)),
        i => Some((i - 4, 0, 1)),
    }
}

fn xmm(r: Register) -> Option<usize> {
    (r as usize)
        .checked_sub(Register::XMM0 as usize)
        .filter(|&i| i < 16)
}

pub(super) fn memory_len(size: MemorySize) -> Option<usize> {
    use MemorySize as S;
    Some(match size {
        S::UInt8 | S::Int8 => 1,
        S::UInt16 | S::Int16 | S::WordOffset => 2,
        S::UInt32 | S::Int32 | S::DwordOffset | S::Float32 => 4,
        S::UInt64 | S::Int64 | S::QwordOffset | S::Float64 => 8,
        S::UInt128
        | S::Int128
        | S::Packed128_Float32
        | S::Packed128_Float64
        | S::Packed128_Int8
        | S::Packed128_UInt8
        | S::Packed128_Int16
        | S::Packed128_UInt16
        | S::Packed128_Int32
        | S::Packed128_UInt32
        | S::Packed128_Int64
        | S::Packed128_UInt64 => 16,
        _ => return None,
    })
}

/// Bytes of an immediate of `kind` the instruction itself holds.
fn encoded_len(kind: OpKind) -> usize {
    use OpKind as K;
    match kind {
        K::Immediate16 => 2,
        K::Immediate32 | K::Immediate32to64 => 4,
        K::Immediate64 => 8,
        _ => 1,
    }
}

fn immediate_len(kind: OpKind) -> Option<usize> {
    use OpKind as K;
    Some(match kind {
        K::Immediate8 => 1,
        K::Immediate16 | K::Immediate8to16 => 2,
        K::Immediate32 | K::Immediate8to32 => 4,
        K::Immediate64 | K::Immediate8to64 | K::Immediate32to64 => 8,
        _ => return None,
    })
}
