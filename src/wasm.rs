//! Pure-Rust WebAssembly v1 binary decoder and structured control-flow lifter.
//!
//! Lifts Wasm modules directly into `ir::Model` without requiring a Ghidra SLEIGH spec,
//! preserving function signatures, imports, exports, globals, structured control flow
//! (`if`, `while`, `switch`, `return`), calls, and data-segment strings.

use crate::analyze::Options;
use crate::image::Program;
use crate::ir::*;
use anyhow::{bail, Result};
use std::collections::{BTreeMap, BTreeSet};

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(|| anyhow::anyhow!("unexpected EOF in wasm"))?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| anyhow::anyhow!("wasm slice overflow"))?;
        let s = self.data.get(self.pos..end).ok_or_else(|| anyhow::anyhow!("unexpected EOF in wasm"))?;
        self.pos = end;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32> {
        let mut res = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.u8()?;
            res |= ((b & 0x7f) as u32).checked_shl(shift).unwrap_or(0);
            if b & 0x80 == 0 {
                return Ok(res);
            }
            shift += 7;
        }
        bail!("invalid u32 LEB128")
    }

    fn i32(&mut self) -> Result<i32> {
        let mut res = 0i32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.u8()?;
            res |= ((b & 0x7f) as i32).wrapping_shl(shift);
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 32 && (b & 0x40) != 0 {
                    res |= !0i32 << shift;
                }
                return Ok(res);
            }
        }
        bail!("invalid i32 LEB128")
    }

    fn i64(&mut self) -> Result<i64> {
        let mut res = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.u8()?;
            res |= ((b & 0x7f) as i64).wrapping_shl(shift);
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return Ok(res);
            }
        }
        bail!("invalid i64 LEB128")
    }

    fn f32(&mut self) -> Result<f32> {
        let b = self.bytes(4)?;
        Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn f64(&mut self) -> Result<f64> {
        let b = self.bytes(8)?;
        Ok(f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }

    fn name(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        let b = self.bytes(n)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    Ref,
}

impl ValType {
    fn parse(b: u8) -> Self {
        match b {
            0x7f => Self::I32,
            0x7e => Self::I64,
            0x7d => Self::F32,
            0x7c => Self::F64,
            0x7b => Self::V128,
            _ => Self::Ref,
        }
    }

    fn c99(self) -> &'static str {
        match self {
            Self::I32 => "int32_t",
            Self::I64 => "int64_t",
            Self::F32 => "float",
            Self::F64 => "double",
            Self::V128 => "uint128_t",
            Self::Ref => "void *",
        }
    }
}

#[derive(Clone)]
struct FuncType {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

struct WasmImport {
    module: String,
    name: String,
    kind: u8,
    type_idx: u32,
}

struct WasmGlobal {
    ty: ValType,
    init: Option<i64>,
}

struct WasmExport {
    name: String,
    kind: u8,
    index: u32,
}

struct CodeBody<'a> {
    file_offset: u64,
    size: u64,
    locals: Vec<ValType>,
    code: &'a [u8],
}

struct DataSeg<'a> {
    offset: Option<u64>,
    bytes: &'a [u8],
}

fn skip_limits(r: &mut Reader) -> Result<()> {
    let flags = r.u8()?;
    let _ = r.u32()?;
    if flags & 1 != 0 {
        let _ = r.u32()?;
    }
    Ok(())
}

fn read_const_expr(r: &mut Reader) -> Result<Option<i64>> {
    let mut val = None;
    loop {
        let op = r.u8()?;
        match op {
            0x0b => return Ok(val),
            0x41 => val = Some(r.i32()? as i64),
            0x42 => val = Some(r.i64()?),
            0x43 => {
                let _ = r.f32()?;
            }
            0x44 => {
                let _ = r.f64()?;
            }
            0x23 => {
                let _ = r.u32()?;
            }
            0xd0 => {
                let _ = r.u8()?;
            }
            0xd2 => {
                let _ = r.u32()?;
            }
            0xfd => {
                let sub = r.u32()?;
                if sub == 12 {
                    let _ = r.bytes(16)?;
                }
            }
            _ => {
                // Advance to 0x0b end if unknown extended const expr.
                while !r.eof() && r.u8()? != 0x0b {}
                return Ok(val);
            }
        }
    }
}

fn parse_name_section(data: &[u8], fn_names: &mut BTreeMap<u32, String>, local_names: &mut BTreeMap<u32, BTreeMap<u32, String>>) {
    let mut r = Reader::new(data);
    while !r.eof() {
        let Ok(sub_id) = r.u8() else { break };
        let Ok(sub_len) = r.u32() else { break };
        let Ok(sub_bytes) = r.bytes(sub_len as usize) else { break };
        let mut sr = Reader::new(sub_bytes);
        match sub_id {
            1 => {
                if let Ok(count) = sr.u32() {
                    for _ in 0..count {
                        if let (Ok(idx), Ok(name)) = (sr.u32(), sr.name()) {
                            if !name.is_empty() {
                                fn_names.entry(idx).or_insert(name);
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            2 => {
                if let Ok(fcount) = sr.u32() {
                    for _ in 0..fcount {
                        let (Ok(fidx), Ok(lcount)) = (sr.u32(), sr.u32()) else { break };
                        let entry = local_names.entry(fidx).or_default();
                        for _ in 0..lcount {
                            if let (Ok(lidx), Ok(name)) = (sr.u32(), sr.name()) {
                                if !name.is_empty() {
                                    entry.insert(lidx, name);
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

enum FrameKind {
    Func,
    Block,
    Loop,
    If { cond: Expr, then_stmts: Vec<Stmt>, in_else: bool },
}

struct Frame {
    kind: FrameKind,
    label: String,
    stmts: Vec<Stmt>,
    stack_base: usize,
    result_vars: Vec<String>,
    branched: bool,
}

struct Lifter<'a> {
    types: &'a [FuncType],
    fn_names: &'a [String],
    fn_types: &'a [usize],
    imported_fn_count: usize,
    global_names: &'a [String],
    local_names: Vec<String>,
    extra_locals: Vec<Variable>,
    data_segs: &'a [DataSeg<'a>],
    elem_tables: &'a BTreeMap<u32, Vec<u32>>,
    stack: Vec<Expr>,
    frames: Vec<Frame>,
    temp_seq: usize,
    label_seq: usize,
    calls: BTreeSet<String>,
    uses: BTreeSet<String>,
    globals_used: BTreeMap<String, String>,
    strings: BTreeSet<String>,
    indirect: bool,
    insns: u64,
    decisions: u64,
    raw: usize,
    warnings: Vec<String>,
}

impl<'a> Lifter<'a> {
    fn pop(&mut self) -> Expr {
        self.stack.pop().unwrap_or_else(|| Expr::Int("0".into()))
    }

    fn emit(&mut self, s: Stmt) {
        if let Some(f) = self.frames.last_mut() {
            f.stmts.push(s);
        }
    }

    fn fresh_temp(&mut self, ty: &'static str) -> String {
        self.temp_seq += 1;
        let name = format!("t_{}", self.temp_seq);
        self.extra_locals.push(Variable { name: name.clone(), ty: ty.into() });
        name
    }

    fn fresh_label(&mut self, prefix: &str) -> String {
        self.label_seq += 1;
        format!("{prefix}_{}", self.label_seq)
    }

    fn string_at(&self, addr: u64) -> Option<String> {
        if addr < 8 {
            return None;
        }
        for seg in self.data_segs {
            let Some(base) = seg.offset else { continue };
            if addr >= base && addr - base < seg.bytes.len() as u64 {
                let off = (addr - base) as usize;
                let tail = &seg.bytes[off..];
                let n = tail.iter().take(256).position(|&b| b == 0)?;
                if n >= 4 {
                    if let Ok(s) = std::str::from_utf8(&tail[..n]) {
                        if s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r')) {
                            return Some(s.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    fn block_results(&mut self, r: &mut Reader) -> Result<Vec<&'static str>> {
        let bt = r.u8()?;
        match bt {
            0x40 => Ok(Vec::new()),
            0x7f | 0x7e | 0x7d | 0x7c | 0x7b | 0x70 | 0x6f => Ok(vec![ValType::parse(bt).c99()]),
            _ => {
                // Multi-value / signed LEB128 type index; rewind 1 byte and decode as i32.
                r.pos -= 1;
                let idx = r.i32()?;
                if idx >= 0 {
                    Ok(self
                        .types
                        .get(idx as usize)
                        .map(|t| t.results.iter().map(|v| v.c99()).collect())
                        .unwrap_or_default())
                } else {
                    Ok(Vec::new())
                }
            }
        }
    }

    fn branch_stmt(&mut self, depth: u32) -> Vec<Stmt> {
        let frames_len = self.frames.len();
        let idx = frames_len.saturating_sub(1 + depth as usize);
        let Some(target) = self.frames.get_mut(idx) else {
            return vec![Stmt::Return(None)];
        };
        target.branched = true;
        let is_func = matches!(target.kind, FrameKind::Func);
        let is_loop = matches!(target.kind, FrameKind::Loop);
        let is_innermost_loop = is_loop && idx + 1 == frames_len;
        let label = target.label.clone();
        let rvars = target.result_vars.clone();
        let mut stmts = Vec::new();
        if is_func {
            let val = if !rvars.is_empty() { Some(self.pop()) } else { None };
            stmts.push(Stmt::Return(val));
            return stmts;
        }
        if !is_loop && !rvars.is_empty() {
            let mut vals: Vec<Expr> = (0..rvars.len()).map(|_| self.pop()).collect();
            vals.reverse();
            for (rv, val) in rvars.into_iter().zip(vals) {
                stmts.push(Stmt::Assign { target: Expr::Var(rv), value: val });
            }
        }
        if is_innermost_loop {
            stmts.push(Stmt::Continue);
        } else {
            stmts.push(Stmt::Goto(label));
        }
        stmts
    }

    fn load(&mut self, r: &mut Reader, ty: &'static str) -> Result<()> {
        let _align = r.u32()?;
        let offset = r.u32()?;
        let base = self.pop();
        let addr = if offset == 0 {
            base
        } else {
            Expr::Binary { op: "+", left: Box::new(base), right: Box::new(Expr::Int(offset.to_string())) }
        };
        self.stack.push(Expr::Deref(Box::new(Expr::Cast { to: format!("{ty} *"), value: Box::new(addr) })));
        Ok(())
    }

    fn store(&mut self, r: &mut Reader, ty: &'static str) -> Result<()> {
        let _align = r.u32()?;
        let offset = r.u32()?;
        let val = self.pop();
        let base = self.pop();
        let addr = if offset == 0 {
            base
        } else {
            Expr::Binary { op: "+", left: Box::new(base), right: Box::new(Expr::Int(offset.to_string())) }
        };
        self.emit(Stmt::Assign {
            target: Expr::Deref(Box::new(Expr::Cast { to: format!("{ty} *"), value: Box::new(addr) })),
            value: val,
        });
        Ok(())
    }

    fn binop(&mut self, op: &'static str) {
        let rhs = self.pop();
        let lhs = self.pop();
        self.stack.push(Expr::Binary { op, left: Box::new(lhs), right: Box::new(rhs) });
    }

    fn unsigned_binop(&mut self, op: &'static str, ty: &'static str) {
        let rhs = self.pop();
        let lhs = self.pop();
        self.stack.push(Expr::Binary {
            op,
            left: Box::new(Expr::Cast { to: ty.into(), value: Box::new(lhs) }),
            right: Box::new(Expr::Cast { to: ty.into(), value: Box::new(rhs) }),
        });
    }

    fn prim1(&mut self, name: &str) {
        let a = self.pop();
        self.stack.push(Expr::Call(Box::new(Call { target: Target::Primitive(name.into()), arguments: vec![a] })));
    }

    fn prim2(&mut self, name: &str) {
        let b = self.pop();
        let a = self.pop();
        self.stack.push(Expr::Call(Box::new(Call { target: Target::Primitive(name.into()), arguments: vec![a, b] })));
    }

    fn run(&mut self, code: &[u8], max_insns: u32, ret_ty: Option<&'static str>) -> Vec<Stmt> {
        self.frames.push(Frame {
            kind: FrameKind::Func,
            label: "func_end".into(),
            stmts: Vec::new(),
            stack_base: 0,
            result_vars: ret_ty.map(|_| vec!["__ret".into()]).unwrap_or_default(),
            branched: false,
        });
        let mut r = Reader::new(code);
        while !r.eof() {
            if self.insns >= max_insns as u64 {
                self.warnings.push(format!("stopped after {max_insns} instructions"));
                break;
            }
            let Ok(op) = r.u8() else { break };
            self.insns += 1;
            let step: Result<bool> = (|| -> Result<bool> {
                match op {
                    0x00 => {
                        self.emit(Stmt::Call(Call { target: Target::Primitive("TRAP".into()), arguments: Vec::new() }));
                    }
                    0x01 => {} // nop
                    0x02 => {
                        let rtys = self.block_results(&mut r)?;
                        let rvars = rtys.into_iter().map(|t| self.fresh_temp(t)).collect();
                        let label = self.fresh_label("blk");
                        self.frames.push(Frame { kind: FrameKind::Block, label, stmts: Vec::new(), stack_base: self.stack.len(), result_vars: rvars, branched: false });
                    }
                    0x03 => {
                        let rtys = self.block_results(&mut r)?;
                        let rvars = rtys.into_iter().map(|t| self.fresh_temp(t)).collect();
                        let label = self.fresh_label("loop");
                        self.decisions += 1;
                        self.frames.push(Frame { kind: FrameKind::Loop, label, stmts: Vec::new(), stack_base: self.stack.len(), result_vars: rvars, branched: false });
                    }
                    0x04 => {
                        let rtys = self.block_results(&mut r)?;
                        let cond = self.pop();
                        let rvars = rtys.into_iter().map(|t| self.fresh_temp(t)).collect();
                        let label = self.fresh_label("if");
                        self.decisions += 1;
                        self.frames.push(Frame {
                            kind: FrameKind::If { cond, then_stmts: Vec::new(), in_else: false },
                            label,
                            stmts: Vec::new(),
                            stack_base: self.stack.len(),
                            result_vars: rvars,
                            branched: false,
                        });
                    }
                    0x05 => {
                        // else
                        let save_rvars = self
                            .frames
                            .last()
                            .filter(|top| !top.result_vars.is_empty() && self.stack.len() > top.stack_base)
                            .map(|top| top.result_vars.clone())
                            .unwrap_or_default();
                        if !save_rvars.is_empty() {
                            let mut vals: Vec<Expr> = (0..save_rvars.len()).map(|_| self.pop()).collect();
                            vals.reverse();
                            for (rv, val) in save_rvars.into_iter().zip(vals) {
                                self.emit(Stmt::Assign { target: Expr::Var(rv), value: val });
                            }
                        }
                        if let Some(top) = self.frames.last_mut() {
                            self.stack.truncate(top.stack_base);
                            let taken = std::mem::take(&mut top.stmts);
                            if let FrameKind::If { then_stmts, in_else, .. } = &mut top.kind {
                                *then_stmts = taken;
                                *in_else = true;
                            }
                        }
                    }
                    0x0b => {
                        // end
                        let Some(mut frame) = self.frames.pop() else { return Ok(true) };
                        let avail = self.stack.len().saturating_sub(frame.stack_base);
                        let take = if frame.result_vars.is_empty() { 0 } else { avail.min(frame.result_vars.len()) };
                        let mut top_vals: Vec<Expr> = (0..take).map(|_| self.pop()).collect();
                        top_vals.reverse();
                        self.stack.truncate(frame.stack_base);
                        match frame.kind {
                            FrameKind::Func => {
                                if let Some(v) = top_vals.into_iter().next() {
                                    if ret_ty.is_some() {
                                        frame.stmts.push(Stmt::Return(Some(v)));
                                    }
                                }
                                self.frames.push(frame);
                                return Ok(true);
                            }
                            FrameKind::Block => {
                                for (rv, v) in frame.result_vars.iter().zip(top_vals) {
                                    frame.stmts.push(Stmt::Assign { target: Expr::Var(rv.clone()), value: v });
                                }
                                for s in frame.stmts {
                                    self.emit(s);
                                }
                                if frame.branched {
                                    self.emit(Stmt::Label(frame.label));
                                }
                                for rv in frame.result_vars {
                                    self.stack.push(Expr::Var(rv));
                                }
                            }
                            FrameKind::Loop => {
                                for (rv, v) in frame.result_vars.iter().zip(top_vals) {
                                    frame.stmts.push(Stmt::Assign { target: Expr::Var(rv.clone()), value: v });
                                }
                                if frame.branched {
                                    let mut body = Vec::with_capacity(frame.stmts.len() + 2);
                                    body.push(Stmt::Label(frame.label));
                                    body.extend(frame.stmts);
                                    body.push(Stmt::Break);
                                    self.emit(Stmt::While { condition: Expr::Bool(true), body });
                                } else {
                                    for s in frame.stmts {
                                        self.emit(s);
                                    }
                                }
                                for rv in frame.result_vars {
                                    self.stack.push(Expr::Var(rv));
                                }
                            }
                            FrameKind::If { cond, then_stmts, in_else } => {
                                for (rv, v) in frame.result_vars.iter().zip(top_vals) {
                                    frame.stmts.push(Stmt::Assign { target: Expr::Var(rv.clone()), value: v });
                                }
                                let (then, otherwise) = if in_else { (then_stmts, frame.stmts) } else { (frame.stmts, Vec::new()) };
                                self.emit(Stmt::If { condition: cond, then, otherwise });
                                if frame.branched {
                                    self.emit(Stmt::Label(frame.label));
                                }
                                for rv in frame.result_vars {
                                    self.stack.push(Expr::Var(rv));
                                }
                            }
                        }
                    }
                    0x0c => {
                        let depth = r.u32()?;
                        for s in self.branch_stmt(depth) {
                            self.emit(s);
                        }
                    }
                    0x0d => {
                        let depth = r.u32()?;
                        let cond = self.pop();
                        self.decisions += 1;
                        let then = self.branch_stmt(depth);
                        self.emit(Stmt::If { condition: cond, then, otherwise: Vec::new() });
                    }
                    0x0e => {
                        let count = r.u32()? as usize;
                        let mut targets = Vec::with_capacity(count);
                        for _ in 0..count {
                            targets.push(r.u32()?);
                        }
                        let default_t = r.u32()?;
                        let idx_val = self.pop();
                        self.decisions += count as u64;
                        let mut grouped: BTreeMap<u32, Vec<Expr>> = BTreeMap::new();
                        for (i, t) in targets.into_iter().enumerate() {
                            grouped.entry(t).or_default().push(Expr::Int(i.to_string()));
                        }
                        let mut cases = Vec::new();
                        for (t, vals) in grouped {
                            let body = self.branch_stmt(t);
                            cases.push(Case { values: vals, body, falls_through: false });
                        }
                        let def_body = self.branch_stmt(default_t);
                        cases.push(Case { values: Vec::new(), body: def_body, falls_through: false });
                        self.emit(Stmt::Switch { value: idx_val, cases });
                    }
                    0x0f => {
                        let val = if ret_ty.is_some() { Some(self.pop()) } else { None };
                        self.emit(Stmt::Return(val));
                    }
                    0x10 => {
                        let fidx = r.u32()? as usize;
                        let sig = self.fn_types.get(fidx).and_then(|&ti| self.types.get(ti));
                        let argc = sig.map_or(0, |s| s.params.len());
                        let mut args: Vec<Expr> = (0..argc).map(|_| self.pop()).collect();
                        args.reverse();
                        let name = self.fn_names.get(fidx).cloned().unwrap_or_else(|| format!("fn_{fidx}"));
                        let target = if fidx < self.imported_fn_count {
                            self.uses.insert(name.clone());
                            Target::Import(name)
                        } else {
                            self.calls.insert(name.clone());
                            Target::Function(name)
                        };
                        let call = Call { target, arguments: args };
                        if sig.is_some_and(|s| !s.results.is_empty()) {
                            self.stack.push(Expr::Call(Box::new(call)));
                        } else {
                            self.emit(Stmt::Call(call));
                        }
                    }
                    0x11 => {
                        let tidx = r.u32()? as usize;
                        let table_idx = r.u32()?;
                        let callee_idx = self.pop();
                        self.indirect = true;
                        // Resolve type-matching function candidates from the Wasm element table.
                        if let Some(entries) = self.elem_tables.get(&table_idx) {
                            for &fidx in entries {
                                let fi = fidx as usize;
                                if self.fn_types.get(fi).copied() == Some(tidx) {
                                    if let Some(name) = self.fn_names.get(fi) {
                                        if fi < self.imported_fn_count {
                                            self.uses.insert(name.clone());
                                        } else {
                                            self.calls.insert(name.clone());
                                        }
                                    }
                                }
                            }
                        }
                        let sig = self.types.get(tidx);
                        let argc = sig.map_or(0, |s| s.params.len());
                        let mut args: Vec<Expr> = (0..argc).map(|_| self.pop()).collect();
                        args.reverse();
                        let call = Call { target: Target::Pointer(Box::new(callee_idx)), arguments: args };
                        if sig.is_some_and(|s| !s.results.is_empty()) {
                            self.stack.push(Expr::Call(Box::new(call)));
                        } else {
                            self.emit(Stmt::Call(call));
                        }
                    }
                    0x1a => {
                        let v = self.pop();
                        if let Expr::Call(c) = v {
                            self.emit(Stmt::Call(*c));
                        }
                    }
                    0x1b | 0x1c => {
                        if op == 0x1c {
                            let cnt = r.u32()? as usize;
                            let _ = r.bytes(cnt)?;
                        }
                        let cond = self.pop();
                        let val2 = self.pop();
                        let val1 = self.pop();
                        self.stack.push(Expr::Choose { condition: Box::new(cond), then: Box::new(val1), otherwise: Box::new(val2) });
                    }
                    0x20 => {
                        let idx = r.u32()? as usize;
                        let name = self.local_names.get(idx).cloned().unwrap_or_else(|| format!("local_{idx}"));
                        self.stack.push(Expr::Var(name));
                    }
                    0x21 => {
                        let idx = r.u32()? as usize;
                        let val = self.pop();
                        let name = self.local_names.get(idx).cloned().unwrap_or_else(|| format!("local_{idx}"));
                        self.emit(Stmt::Assign { target: Expr::Var(name), value: val });
                    }
                    0x22 => {
                        let idx = r.u32()? as usize;
                        let val = self.pop();
                        let name = self.local_names.get(idx).cloned().unwrap_or_else(|| format!("local_{idx}"));
                        self.emit(Stmt::Assign { target: Expr::Var(name.clone()), value: val });
                        self.stack.push(Expr::Var(name));
                    }
                    0x23 => {
                        let idx = r.u32()? as usize;
                        let name = self.global_names.get(idx).cloned().unwrap_or_else(|| format!("global_{idx}"));
                        self.globals_used.entry(name.clone()).or_insert_with(|| "int32_t".into());
                        self.stack.push(Expr::Global(name));
                    }
                    0x24 => {
                        let idx = r.u32()? as usize;
                        let val = self.pop();
                        let name = self.global_names.get(idx).cloned().unwrap_or_else(|| format!("global_{idx}"));
                        self.globals_used.entry(name.clone()).or_insert_with(|| "int32_t".into());
                        self.emit(Stmt::Assign { target: Expr::Global(name), value: val });
                    }
                    0x28 => self.load(&mut r, "int32_t")?,
                    0x29 => self.load(&mut r, "int64_t")?,
                    0x2a => self.load(&mut r, "float")?,
                    0x2b => self.load(&mut r, "double")?,
                    0x2c => self.load(&mut r, "int8_t")?,
                    0x2d => self.load(&mut r, "uint8_t")?,
                    0x2e => self.load(&mut r, "int16_t")?,
                    0x2f => self.load(&mut r, "uint16_t")?,
                    0x30 => self.load(&mut r, "int8_t")?,
                    0x31 => self.load(&mut r, "uint8_t")?,
                    0x32 => self.load(&mut r, "int16_t")?,
                    0x33 => self.load(&mut r, "uint16_t")?,
                    0x34 => self.load(&mut r, "int32_t")?,
                    0x35 => self.load(&mut r, "uint32_t")?,
                    0x36 => self.store(&mut r, "int32_t")?,
                    0x37 => self.store(&mut r, "int64_t")?,
                    0x38 => self.store(&mut r, "float")?,
                    0x39 => self.store(&mut r, "double")?,
                    0x3a | 0x3c => self.store(&mut r, "uint8_t")?,
                    0x3b | 0x3d => self.store(&mut r, "uint16_t")?,
                    0x3e => self.store(&mut r, "uint32_t")?,
                    0x3f => {
                        let _ = r.u8()?;
                        self.stack.push(Expr::Call(Box::new(Call { target: Target::Primitive("memory_size".into()), arguments: Vec::new() })));
                    }
                    0x40 => {
                        let _ = r.u8()?;
                        self.prim1("memory_grow");
                    }
                    0x41 => {
                        let v = r.i32()?;
                        if v >= 0 {
                            if let Some(s) = self.string_at(v as u64) {
                                self.strings.insert(s);
                            }
                        }
                        self.stack.push(Expr::Int(v.to_string()));
                    }
                    0x42 => {
                        let v = r.i64()?;
                        self.stack.push(Expr::Int(v.to_string()));
                    }
                    0x43 => {
                        let v = r.f32()?;
                        self.stack.push(Expr::Real(format!("{v}")));
                    }
                    0x44 => {
                        let v = r.f64()?;
                        self.stack.push(Expr::Real(format!("{v}")));
                    }
                    0x45 | 0x50 => {
                        let a = self.pop();
                        self.stack.push(Expr::Binary { op: "==", left: Box::new(a), right: Box::new(Expr::Int("0".into())) });
                    }
                    0x46 | 0x51 | 0x5b | 0x61 => self.binop("=="),
                    0x47 | 0x52 | 0x5c | 0x62 => self.binop("!="),
                    0x48 | 0x53 | 0x5d | 0x63 => self.binop("<"),
                    0x49 => self.unsigned_binop("<", "uint32_t"),
                    0x54 => self.unsigned_binop("<", "uint64_t"),
                    0x4a | 0x55 | 0x5e | 0x64 => self.binop(">"),
                    0x4b => self.unsigned_binop(">", "uint32_t"),
                    0x56 => self.unsigned_binop(">", "uint64_t"),
                    0x4c | 0x57 | 0x5f | 0x65 => self.binop("<="),
                    0x4d => self.unsigned_binop("<=", "uint32_t"),
                    0x58 => self.unsigned_binop("<=", "uint64_t"),
                    0x4e | 0x59 | 0x60 | 0x66 => self.binop(">="),
                    0x4f => self.unsigned_binop(">=", "uint32_t"),
                    0x5a => self.unsigned_binop(">=", "uint64_t"),
                    0x67 | 0x79 => self.prim1("clz"),
                    0x68 | 0x7a => self.prim1("ctz"),
                    0x69 | 0x7b => self.prim1("popcnt"),
                    0x6a | 0x7c | 0x92 | 0xa0 => self.binop("+"),
                    0x6b | 0x7d | 0x93 | 0xa1 => self.binop("-"),
                    0x6c | 0x7e | 0x94 | 0xa2 => self.binop("*"),
                    0x6d | 0x7f | 0x95 | 0xa3 => self.binop("/"),
                    0x6e => self.unsigned_binop("/", "uint32_t"),
                    0x80 => self.unsigned_binop("/", "uint64_t"),
                    0x6f | 0x81 => self.binop("%"),
                    0x70 => self.unsigned_binop("%", "uint32_t"),
                    0x82 => self.unsigned_binop("%", "uint64_t"),
                    0x71 | 0x83 => self.binop("&"),
                    0x72 | 0x84 => self.binop("|"),
                    0x73 | 0x85 => self.binop("^"),
                    0x74 | 0x86 => self.binop("<<"),
                    0x75 | 0x87 => self.binop(">>"),
                    0x76 => self.unsigned_binop(">>", "uint32_t"),
                    0x88 => self.unsigned_binop(">>", "uint64_t"),
                    0x77 | 0x89 => self.prim2("rotl"),
                    0x78 | 0x8a => self.prim2("rotr"),
                    0x8b | 0x99 => self.prim1("fabs"),
                    0x8c | 0x9a => {
                        let a = self.pop();
                        self.stack.push(Expr::Unary { op: "-", value: Box::new(a) });
                    }
                    0x8d | 0x9b => self.prim1("ceil"),
                    0x8e | 0x9c => self.prim1("floor"),
                    0x8f | 0x9d => self.prim1("trunc"),
                    0x90 | 0x9e => self.prim1("nearbyint"),
                    0x91 | 0x9f => self.prim1("sqrt"),
                    0x96 | 0xa4 => self.prim2("fmin"),
                    0x97 | 0xa5 => self.prim2("fmax"),
                    0x98 | 0xa6 => self.prim2("copysign"),
                    0xa7 | 0xa8 | 0xaa => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int32_t".into(), value: Box::new(v) });
                    }
                    0xa9 | 0xab => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "uint32_t".into(), value: Box::new(v) });
                    }
                    0xac | 0xae | 0xb0 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int64_t".into(), value: Box::new(v) });
                    }
                    0xad | 0xaf | 0xb1 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "uint64_t".into(), value: Box::new(v) });
                    }
                    0xb2..=0xb6 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "float".into(), value: Box::new(v) });
                    }
                    0xb7..=0xbb => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "double".into(), value: Box::new(v) });
                    }
                    0xbc => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int32_t".into(), value: Box::new(v) });
                    }
                    0xbd => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int64_t".into(), value: Box::new(v) });
                    }
                    0xbe => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "float".into(), value: Box::new(v) });
                    }
                    0xbf => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "double".into(), value: Box::new(v) });
                    }
                    0xc0 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int32_t".into(), value: Box::new(Expr::Cast { to: "int8_t".into(), value: Box::new(v) }) });
                    }
                    0xc1 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int32_t".into(), value: Box::new(Expr::Cast { to: "int16_t".into(), value: Box::new(v) }) });
                    }
                    0xc2 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int64_t".into(), value: Box::new(Expr::Cast { to: "int8_t".into(), value: Box::new(v) }) });
                    }
                    0xc3 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int64_t".into(), value: Box::new(Expr::Cast { to: "int16_t".into(), value: Box::new(v) }) });
                    }
                    0xc4 => {
                        let v = self.pop();
                        self.stack.push(Expr::Cast { to: "int64_t".into(), value: Box::new(Expr::Cast { to: "int32_t".into(), value: Box::new(v) }) });
                    }
                    0xfc => {
                        let sub = r.u32()?;
                        match sub {
                            0..=7 => {
                                let v = self.pop();
                                let to = match sub {
                                    0 | 2 => "int32_t",
                                    1 | 3 => "uint32_t",
                                    4 | 6 => "int64_t",
                                    _ => "uint64_t",
                                };
                                self.stack.push(Expr::Cast { to: to.into(), value: Box::new(v) });
                            }
                            8 => {
                                let _seg = r.u32()?;
                                let _mem = r.u8()?;
                                let len = self.pop();
                                let src = self.pop();
                                let dst = self.pop();
                                self.emit(Stmt::Call(Call { target: Target::Primitive("memory_init".into()), arguments: vec![dst, src, len] }));
                            }
                            9 => {
                                let _seg = r.u32()?;
                            }
                            10 => {
                                let _d = r.u8()?;
                                let _s = r.u8()?;
                                let len = self.pop();
                                let src = self.pop();
                                let dst = self.pop();
                                self.emit(Stmt::Call(Call { target: Target::Primitive("memory_copy".into()), arguments: vec![dst, src, len] }));
                            }
                            11 => {
                                let _m = r.u8()?;
                                let len = self.pop();
                                let val = self.pop();
                                let dst = self.pop();
                                self.emit(Stmt::Call(Call { target: Target::Primitive("memory_fill".into()), arguments: vec![dst, val, len] }));
                            }
                            _ => {
                                self.raw += 1;
                                self.emit(Stmt::Raw(format!("wasm_0xfc_{sub}")));
                                return Ok(true);
                            }
                        }
                    }
                    0xfd => {
                        // WebAssembly 128-bit SIMD prefix (all immediates decoded accurately).
                        let sub = r.u32()?;
                        match sub {
                            // v128.load* (memarg: align, offset)
                            0..=10 | 92 | 93 => {
                                let _align = r.u32()?;
                                let offset = r.u32()?;
                                let base = self.pop();
                                let addr = if offset == 0 {
                                    base
                                } else {
                                    Expr::Binary { op: "+", left: Box::new(base), right: Box::new(Expr::Int(offset.to_string())) }
                                };
                                let name = match sub {
                                    0 => "v128_load",
                                    7 => "v128_load8_splat",
                                    8 => "v128_load16_splat",
                                    9 => "v128_load32_splat",
                                    10 => "v128_load64_splat",
                                    92 => "v128_load32_zero",
                                    93 => "v128_load64_zero",
                                    _ => "v128_load_ext",
                                };
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive(name.into()),
                                    arguments: vec![addr],
                                })));
                            }
                            // v128.store (memarg: align, offset)
                            11 => {
                                let _align = r.u32()?;
                                let offset = r.u32()?;
                                let val = self.pop();
                                let base = self.pop();
                                let addr = if offset == 0 {
                                    base
                                } else {
                                    Expr::Binary { op: "+", left: Box::new(base), right: Box::new(Expr::Int(offset.to_string())) }
                                };
                                self.emit(Stmt::Call(Call {
                                    target: Target::Primitive("v128_store".into()),
                                    arguments: vec![addr, val],
                                }));
                            }
                            // v128.const (16-byte literal)
                            12 => {
                                let b = r.bytes(16)?;
                                let lo = u64::from_le_bytes(b[0..8].try_into().unwrap());
                                let hi = u64::from_le_bytes(b[8..16].try_into().unwrap());
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive("v128_const".into()),
                                    arguments: vec![Expr::Int(lo.to_string()), Expr::Int(hi.to_string())],
                                })));
                            }
                            // i8x16.shuffle (16 lane indices)
                            13 => {
                                let b = r.bytes(16)?;
                                let lo = u64::from_le_bytes(b[0..8].try_into().unwrap());
                                let hi = u64::from_le_bytes(b[8..16].try_into().unwrap());
                                let rhs = self.pop();
                                let lhs = self.pop();
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive("i8x16_shuffle".into()),
                                    arguments: vec![lhs, rhs, Expr::Int(lo.to_string()), Expr::Int(hi.to_string())],
                                })));
                            }
                            // extract_lane (1-byte lane idx)
                            21 | 22 | 24 | 25 | 27 | 29 | 31 | 33 => {
                                let lane = r.u8()?;
                                let vec = self.pop();
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive("v128_extract_lane".into()),
                                    arguments: vec![vec, Expr::Int(lane.to_string())],
                                })));
                            }
                            // replace_lane (1-byte lane idx)
                            23 | 26 | 28 | 30 | 32 | 34 => {
                                let lane = r.u8()?;
                                let val = self.pop();
                                let vec = self.pop();
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive("v128_replace_lane".into()),
                                    arguments: vec![vec, Expr::Int(lane.to_string()), val],
                                })));
                            }
                            // v128.load{8,16,32,64}_lane (memarg + 1-byte lane idx)
                            84..=87 => {
                                let _align = r.u32()?;
                                let offset = r.u32()?;
                                let lane = r.u8()?;
                                let vec = self.pop();
                                let base = self.pop();
                                let addr = if offset == 0 {
                                    base
                                } else {
                                    Expr::Binary { op: "+", left: Box::new(base), right: Box::new(Expr::Int(offset.to_string())) }
                                };
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive("v128_load_lane".into()),
                                    arguments: vec![addr, vec, Expr::Int(lane.to_string())],
                                })));
                            }
                            // v128.store{8,16,32,64}_lane (memarg + 1-byte lane idx)
                            88..=91 => {
                                let _align = r.u32()?;
                                let offset = r.u32()?;
                                let lane = r.u8()?;
                                let vec = self.pop();
                                let base = self.pop();
                                let addr = if offset == 0 {
                                    base
                                } else {
                                    Expr::Binary { op: "+", left: Box::new(base), right: Box::new(Expr::Int(offset.to_string())) }
                                };
                                self.emit(Stmt::Call(Call {
                                    target: Target::Primitive("v128_store_lane".into()),
                                    arguments: vec![addr, vec, Expr::Int(lane.to_string())],
                                }));
                            }
                            // v128.bitselect (ternary, 0 immediates)
                            82 => {
                                let c = self.pop();
                                let b = self.pop();
                                let a = self.pop();
                                self.stack.push(Expr::Call(Box::new(Call {
                                    target: Target::Primitive("v128_bitselect".into()),
                                    arguments: vec![a, b, c],
                                })));
                            }
                            // Unary 0-immediate SIMD ops (splats, not, any_true, abs/neg/bitmask/conversions)
                            15..=20
                            | 77
                            | 83
                            | 94..=106
                            | 124..=132
                            | 160..=164
                            | 192..=196
                            | 224..=228
                            | 236..=239
                            | 248..=255 => {
                                let name = match sub {
                                    15 => "i8x16_splat",
                                    16 => "i16x8_splat",
                                    17 => "i32x4_splat",
                                    18 => "i64x2_splat",
                                    19 => "f32x4_splat",
                                    20 => "f64x2_splat",
                                    77 => "v128_not",
                                    83 => "v128_any_true",
                                    _ => "v128_unary",
                                };
                                self.prim1(name);
                            }
                            // Binary 0-immediate SIMD ops (swizzle, comparisons, bitwise, lane arithmetic)
                            _ => {
                                let name = match sub {
                                    14 => "i8x16_swizzle",
                                    78 => "v128_and",
                                    79 => "v128_andnot",
                                    80 => "v128_or",
                                    81 => "v128_xor",
                                    110 => "i8x16_add",
                                    142 => "i16x8_add",
                                    174 => "i32x4_add",
                                    206 => "i64x2_add",
                                    228 => "f32x4_add",
                                    240 => "f64x2_add",
                                    _ => "v128_binop",
                                };
                                self.prim2(name);
                            }
                        }
                    }
                    other => {
                        self.raw += 1;
                        self.emit(Stmt::Raw(format!("wasm_op_{other:#x}")));
                        return Ok(true);
                    }
                }
                Ok(false)
            })();
            match step {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => {
                    self.raw += 1;
                    self.warnings.push(format!("wasm decode stopped: {e}"));
                    break;
                }
            }
        }
        std::mem::take(&mut self.frames).into_iter().next().map_or_else(Vec::new, |f| f.stmts)
    }
}

/// Lift a WebAssembly binary module directly into `ir::Model`.
pub fn lift_module(data: &[u8], _p: &Program, o: &Options, m: &mut Model) -> Result<()> {
    if data.len() < 8 || &data[0..4] != b"\0asm" {
        bail!("not a WebAssembly module");
    }
    let mut r = Reader::new(&data[8..]);
    let mut types: Vec<FuncType> = Vec::new();
    let mut imports: Vec<WasmImport> = Vec::new();
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut globals: Vec<WasmGlobal> = Vec::new();
    let mut exports: Vec<WasmExport> = Vec::new();
    let mut start_fn: Option<u32> = None;
    let mut bodies: Vec<CodeBody<'_>> = Vec::new();
    let mut data_segs: Vec<DataSeg<'_>> = Vec::new();
    let mut elem_tables: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut dwarf_secs: BTreeMap<String, &[u8]> = BTreeMap::new();
    let mut name_fns: BTreeMap<u32, String> = BTreeMap::new();
    let mut name_locals: BTreeMap<u32, BTreeMap<u32, String>> = BTreeMap::new();

    while !r.eof() {
        let sec_id = r.u8()?;
        let sec_len = r.u32()? as usize;
        let sec_start = 8 + r.pos;
        let sec_bytes = r.bytes(sec_len)?;
        let mut sr = Reader::new(sec_bytes);
        match sec_id {
            0 => {
                if let Ok(cname) = sr.name() {
                    if cname == "name" {
                        parse_name_section(&sec_bytes[sr.pos..], &mut name_fns, &mut name_locals);
                    } else if cname.starts_with(".debug_") {
                        dwarf_secs.insert(cname, &sec_bytes[sr.pos..]);
                    }
                }
            }
            1 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    if sr.u8()? != 0x60 {
                        break;
                    }
                    let pn = sr.u32()? as usize;
                    let params = (0..pn).map(|_| sr.u8().map(ValType::parse)).collect::<Result<Vec<_>>>()?;
                    let rn = sr.u32()? as usize;
                    let results = (0..rn).map(|_| sr.u8().map(ValType::parse)).collect::<Result<Vec<_>>>()?;
                    types.push(FuncType { params, results });
                }
            }
            2 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let module = sr.name()?;
                    let name = sr.name()?;
                    let kind = sr.u8()?;
                    let type_idx = match kind {
                        0 => sr.u32()?,
                        1 => {
                            let _ = sr.u8()?;
                            skip_limits(&mut sr)?;
                            0
                        }
                        2 => {
                            skip_limits(&mut sr)?;
                            0
                        }
                        3 => {
                            let _ = sr.u8()?;
                            let _ = sr.u8()?;
                            0
                        }
                        _ => 0,
                    };
                    imports.push(WasmImport { module, name, kind, type_idx });
                }
            }
            3 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    func_type_indices.push(sr.u32()?);
                }
            }
            6 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let ty = ValType::parse(sr.u8()?);
                    let _mutable = sr.u8()? != 0;
                    let init = read_const_expr(&mut sr)?;
                    globals.push(WasmGlobal { ty, init });
                }
            }
            7 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let name = sr.name()?;
                    let kind = sr.u8()?;
                    let index = sr.u32()?;
                    exports.push(WasmExport { name, kind, index });
                }
            }
            8 => {
                start_fn = Some(sr.u32()?);
            }
            9 => {
                // Element section: map table_idx -> function indices for `call_indirect` resolution.
                if let Ok(n) = sr.u32() {
                    for _ in 0..n {
                        let Ok(flags) = sr.u32() else { break };
                        let (table_idx, uses_exprs) = match flags {
                            0 => {
                                let _ = read_const_expr(&mut sr);
                                (0u32, false)
                            }
                            1 | 3 => {
                                let _ = sr.u8(); // elemkind
                                (0u32, false)
                            }
                            2 => {
                                let tid = sr.u32().unwrap_or(0);
                                let _ = read_const_expr(&mut sr);
                                let _ = sr.u8(); // elemkind
                                (tid, false)
                            }
                            4 => {
                                let _ = read_const_expr(&mut sr);
                                (0u32, true)
                            }
                            5 | 7 => {
                                let _ = sr.u8(); // reftype
                                (0u32, true)
                            }
                            6 => {
                                let tid = sr.u32().unwrap_or(0);
                                let _ = read_const_expr(&mut sr);
                                let _ = sr.u8(); // reftype
                                (tid, true)
                            }
                            _ => break,
                        };
                        let Ok(count) = sr.u32() else { break };
                        let entry = elem_tables.entry(table_idx).or_default();
                        for _ in 0..count {
                            if uses_exprs {
                                // `ref.func <idx>; end`
                                if let Ok(op) = sr.u8() {
                                    if op == 0xd2 {
                                        if let Ok(fidx) = sr.u32() {
                                            entry.push(fidx);
                                        }
                                        let _ = sr.u8(); // 0x0b end
                                    } else {
                                        while !sr.eof() && sr.u8().unwrap_or(0x0b) != 0x0b {}
                                    }
                                }
                            } else if let Ok(fidx) = sr.u32() {
                                entry.push(fidx);
                            }
                        }
                    }
                }
            }
            10 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let body_len = sr.u32()? as usize;
                    let body_offset = (sec_start + sr.pos) as u64;
                    let body_bytes = sr.bytes(body_len)?;
                    let mut br = Reader::new(body_bytes);
                    let decls = br.u32()?;
                    let mut locals = Vec::new();
                    for _ in 0..decls {
                        let cnt = br.u32()? as usize;
                        let ty = ValType::parse(br.u8()?);
                        for _ in 0..cnt.min(4096) {
                            locals.push(ty);
                        }
                    }
                    let code = &body_bytes[br.pos..];
                    bodies.push(CodeBody { file_offset: body_offset, size: body_len as u64, locals, code });
                }
            }
            11 => {
                let n = sr.u32()?;
                for _ in 0..n {
                    let mode = sr.u32()?;
                    let offset = match mode {
                        0 => read_const_expr(&mut sr)?.and_then(|v| (v >= 0).then_some(v as u64)),
                        1 => None,
                        2 => {
                            let _mem = sr.u32()?;
                            read_const_expr(&mut sr)?.and_then(|v| (v >= 0).then_some(v as u64))
                        }
                        _ => None,
                    };
                    let len = sr.u32()? as usize;
                    let bytes = sr.bytes(len)?;
                    data_segs.push(DataSeg { offset, bytes });
                }
            }
            _ => {}
        }
    }

    // Build unified function index space (imported functions first, then defined functions).
    let mut libs = BTreeSet::new();
    let mut fn_names: Vec<String> = Vec::new();
    let mut fn_types: Vec<usize> = Vec::new();
    m.imports.clear();
    for imp in &imports {
        libs.insert(imp.module.clone());
        match imp.kind {
            0 => {
                let sig = types.get(imp.type_idx as usize);
                fn_names.push(imp.name.clone());
                fn_types.push(imp.type_idx as usize);
                m.imports.push(Import {
                    library: Some(imp.module.clone()),
                    name: imp.name.clone(),
                    kind: "function",
                    demangled: crate::analyze::demangle_name(&imp.name),
                    returns: sig.map(|s| s.results.first().map_or("void", |v| v.c99()).into()),
                    parameters: sig.map(|s| s.params.iter().map(|v| v.c99().to_string()).collect()).unwrap_or_default(),
                    arity: sig.map(|s| s.params.len()),
                });
            }
            3 => {
                m.imports.push(Import {
                    library: Some(imp.module.clone()),
                    name: imp.name.clone(),
                    kind: "data",
                    demangled: None,
                    returns: None,
                    parameters: Vec::new(),
                    arity: None,
                });
            }
            _ => {}
        }
    }
    m.libraries = libs.into_iter().collect();
    let imported_fn_count = fn_names.len();

    let export_fn_names: BTreeMap<u32, String> = exports.iter().filter(|e| e.kind == 0).map(|e| (e.index, e.name.clone())).collect();
    let export_fn_set: BTreeSet<u32> = export_fn_names.keys().copied().collect();

    let mut used_names = BTreeSet::new();
    for n in &fn_names {
        used_names.insert(n.clone());
    }
    for (i, &tidx) in func_type_indices.iter().enumerate() {
        let fidx = (imported_fn_count + i) as u32;
        let raw_name = export_fn_names
            .get(&fidx)
            .or_else(|| name_fns.get(&fidx))
            .cloned()
            .unwrap_or_else(|| format!("fn_{fidx:x}"));
        let mut unique = raw_name;
        while !used_names.insert(unique.clone()) {
            unique = format!("{unique}_{fidx:x}");
        }
        fn_names.push(unique);
        fn_types.push(tidx as usize);
    }

    let imported_global_count = imports.iter().filter(|i| i.kind == 3).count();
    let mut global_names: Vec<String> = imports.iter().filter(|i| i.kind == 3).map(|i| i.name.clone()).collect();
    m.globals.clear();
    for (i, g) in globals.iter().enumerate() {
        let gidx = (imported_global_count + i) as u32;
        let name = exports
            .iter()
            .find(|e| e.kind == 3 && e.index == gidx)
            .map(|e| e.name.clone())
            .unwrap_or_else(|| format!("global_{gidx}"));
        global_names.push(name.clone());
        let initial = g.init.filter(|&v| v != 0).map(|v| match g.ty {
            ValType::I32 => format!("{:08x}", (v as u32).swap_bytes()),
            ValType::I64 => format!("{:016x}", (v as u64).swap_bytes()),
            _ => format!("{:08x}", (v as u32).swap_bytes()),
        });
        m.globals.push(GlobalVariable { name, address: gidx as u64, ty: g.ty.c99().into(), initial });
    }

    if let Some(sf) = start_fn {
        if let Some(bi) = (sf as usize).checked_sub(imported_fn_count) {
            if let Some(b) = bodies.get(bi) {
                m.entry_points = vec![b.file_offset];
            }
        }
    } else if let Some(e) = exports.iter().find(|e| e.kind == 0 && (e.name == "_start" || e.name == "main")) {
        if let Some(bi) = (e.index as usize).checked_sub(imported_fn_count) {
            if let Some(b) = bodies.get(bi) {
                m.entry_points = vec![b.file_offset];
            }
        }
    }

    let wanted: Option<BTreeSet<String>> = (!o.only.is_empty()).then(|| o.only.iter().cloned().collect());
    let mut all_quoted = BTreeSet::new();
    let mut functions = Vec::new();
    for (i, body) in bodies.iter().enumerate() {
        if functions.len() >= o.max_functions {
            m.diagnostics.push(format!("stopped after {} functions (--max-functions)", o.max_functions));
            break;
        }
        let fidx = imported_fn_count + i;
        let name = fn_names[fidx].clone();
        if let Some(w) = &wanted {
            if !w.contains(&name) && !w.contains(&format!("{:#x}", body.file_offset)) {
                continue;
            }
        }
        let sig = types.get(fn_types[fidx]);
        let params_ty = sig.map_or(&[][..], |s| &s.params);
        let ret_ty = sig.and_then(|s| s.results.first()).map(|v| v.c99());
        let lmap = name_locals.get(&(fidx as u32));
        let mut local_names_vec = Vec::with_capacity(params_ty.len() + body.locals.len());
        let mut parameters = Vec::with_capacity(params_ty.len());
        for (pi, &pt) in params_ty.iter().enumerate() {
            let pname = lmap.and_then(|m| m.get(&(pi as u32))).cloned().unwrap_or_else(|| format!("param_{}", pi + 1));
            local_names_vec.push(pname.clone());
            parameters.push(Variable { name: pname, ty: pt.c99().into() });
        }
        let mut locals = Vec::with_capacity(body.locals.len());
        for (li, &lt) in body.locals.iter().enumerate() {
            let idx = params_ty.len() + li;
            let lname = lmap.and_then(|m| m.get(&(idx as u32))).cloned().unwrap_or_else(|| format!("local_{idx}"));
            local_names_vec.push(lname.clone());
            locals.push(Variable { name: lname, ty: lt.c99().into() });
        }

        let mut lifter = Lifter {
            types: &types,
            fn_names: &fn_names,
            fn_types: &fn_types,
            imported_fn_count,
            global_names: &global_names,
            local_names: local_names_vec,
            extra_locals: Vec::new(),
            data_segs: &data_segs,
            elem_tables: &elem_tables,
            stack: Vec::new(),
            frames: Vec::new(),
            temp_seq: 0,
            label_seq: 0,
            calls: BTreeSet::new(),
            uses: BTreeSet::new(),
            globals_used: BTreeMap::new(),
            strings: BTreeSet::new(),
            indirect: false,
            insns: 0,
            decisions: 0,
            raw: 0,
            warnings: Vec::new(),
        };
        let stmts = lifter.run(body.code, o.job.max_insns, ret_ty);
        locals.extend(lifter.extra_locals);
        let recovery = if lifter.raw > 0 { "partial" } else { "complete" };
        if lifter.raw > 0 {
            lifter.warnings.push(format!("{} WebAssembly instructions were kept as raw fragments", lifter.raw));
        }
        for s in &lifter.strings {
            all_quoted.insert(s.clone());
        }
        let is_entry = start_fn == Some(fidx as u32) || m.entry_points.contains(&body.file_offset);
        functions.push(Function {
            demangled: crate::analyze::demangle_name(&name),
            source: None,
            recognized: None,
            name,
            address: body.file_offset,
            size: body.size,
            instructions: lifter.insns,
            cyclomatic_complexity: lifter.decisions + 1,
            found_by: "wasm",
            entry_point: is_entry,
            exported: export_fn_set.contains(&(fidx as u32)),
            never_returns: false,
            recovery,
            warnings: lifter.warnings,
            returns: ret_ty.unwrap_or("void").into(),
            parameters,
            signature_from: "wasm",
            parameters_may_be_missing: false,
            declared: None,
            locals: if o.interface_only { Vec::new() } else { locals },
            globals: if o.interface_only {
                Vec::new()
            } else {
                lifter.globals_used.into_iter().map(|(name, ty)| Variable { name, ty }).collect()
            },
            calls: lifter.calls.into_iter().collect(),
            uses: lifter.uses.into_iter().collect(),
            calls_through_pointers: lifter.indirect,
            strings: lifter.strings.into_iter().collect(),
            body: if o.interface_only { Vec::new() } else { stmts },
        });
    }
    if wanted.is_some() && functions.is_empty() {
        bail!("no function matches {}", o.only.join(", "));
    }
    m.functions = functions;
    m.exports = exports
        .into_iter()
        .map(|e| {
            let is_fn = e.kind == 0;
            let func = is_fn.then(|| fn_names.get(e.index as usize).cloned()).flatten();
            let addr = if is_fn {
                (e.index as usize).checked_sub(imported_fn_count).and_then(|bi| bodies.get(bi)).map_or(e.index as u64, |b| b.file_offset)
            } else {
                e.index as u64
            };
            Export { name: e.name, address: addr, kind: if is_fn { "function" } else { "data" }, function: func }
        })
        .collect();

    // Extract unquoted printable strings from active Wasm data segments.
    let mut strings_out = Vec::new();
    for seg in &data_segs {
        let Some(base) = seg.offset else { continue };
        let b = seg.bytes;
        let mut start = 0;
        for end in (0..b.len()).filter(|&i| b[i] == 0) {
            let from = (start..end).rev().find(|&i| b[i] < 0x20 && !b"\t\n\r".contains(&b[i])).map_or(start, |i| i + 1);
            if end.saturating_sub(from) >= 4 {
                if let Ok(s) = std::str::from_utf8(&b[from..end]) {
                    if s.chars().all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r')) && !all_quoted.contains(s) {
                        strings_out.push(StringRef { address: base + from as u64, value: s.to_string() });
                    }
                }
            }
            start = end + 1;
        }
    }
    if dwarf_secs.contains_key(".debug_info") {
        let mut fake_p = Program { format: "WebAssembly".into(), arch: "wasm32".into(), bits: 32, ..Default::default() };
        let mut dbg = crate::debug::DebugInfo::default();
        if crate::debug::read_dwarf_sections(&dwarf_secs, &mut fake_p, &mut dbg).is_ok() {
            m.types = dbg.types;
        }
    }
    m.strings = strings_out;
    m.stripped = name_fns.is_empty();
    m.processor_specification = Some("wasm:LE:32:native".into());
    if o.interface_only {
        m.diagnostics.push("function bodies were left out (--detail interface)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifts_minimal_wasm_add_and_branch() {
        // Minimal valid Wasm module:
        // type 0: (i32, i32) -> i32
        // func 0 (exported "max2"): if (param_1 > param_2) return param_1; else return param_2;
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section (id=1): 1 type: 0x60, 2 params (i32,i32), 1 result (i32)
        wasm.extend_from_slice(&[1, 7, 1, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
        // Function section (id=3): 1 func -> type 0
        wasm.extend_from_slice(&[3, 2, 1, 0]);
        // Export section (id=7): 1 export "max2" kind=0 idx=0
        wasm.extend_from_slice(&[7, 8, 1, 4, b'm', b'a', b'x', b'2', 0, 0]);
        // Code section (id=10): 1 body: 0 locals, local.get 0, local.get 1, i32.gt_s, if(i32) local.get 0 else local.get 1 end, end
        let body = [0u8, 0x20, 0, 0x20, 1, 0x4a, 0x04, 0x7f, 0x20, 0, 0x05, 0x20, 1, 0x0b, 0x0b];
        wasm.push(10);
        wasm.push((body.len() + 2) as u8);
        wasm.push(1);
        wasm.push(body.len() as u8);
        wasm.extend_from_slice(&body);

        let mut m = Model {
            schema: SCHEMA,
            generator: "test".into(),
            sha256: "0".into(),
            size: wasm.len() as u64,
            kind: "executable".into(),
            format: "WebAssembly".into(),
            os: "WASI".into(),
            architecture: "wasm32".into(),
            bits: 32,
            endianness: "little",
            processor_specification: None,
            stripped: false,
            entry_points: Vec::new(),
            diagnostics: Vec::new(),
            libraries: Vec::new(),
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            types: Vec::new(),
            constants: Vec::new(),
            strings: Vec::new(),
            globals: Vec::new(),
            functions: Vec::new(),
            vtables: Vec::new(),
            ioctls: Vec::new(),
            devices: Vec::new(),
            members: Vec::new(),
            ui: None,
            surfaces: None,
            security: None,
            protocols: None,
            data: None,
            resources: Vec::new(),
            help: None,
            code_map: Vec::new(),
        };
        let opts = Options {
            job: crate::engine::Job {
                path: String::new(),
                pdb: None,
                dsym: None,
                svd: None,
                snapshot: None,
                in_process: false,
                sha256: String::new(),
                arch: None,
                base: 0,
                entries: Vec::new(),
                slice: None,
                member: None,
                scan_prologues: false,
                max_insns: 1000,
                measure: false,
                locate: false,
            },
            jobs: 1,
            timeout: std::time::Duration::from_secs(5),
            max_functions: usize::MAX,
            only: Vec::new(),
            interface_only: false,
            data_only: false,
            skip_runtime: false,
            bundle: false,
            fn_cache_dir: None,
            quiet: true,
        };
        lift_module(&wasm, &Program::default(), &opts, &mut m).unwrap();
        assert_eq!(m.functions.len(), 1);
        assert_eq!(m.functions[0].name, "max2");
        assert_eq!(m.functions[0].recovery, "complete");
        assert_eq!(m.functions[0].returns, "int32_t");
        assert_eq!(m.functions[0].parameters.len(), 2);
        let c = crate::emit::c::function_body(&m.functions[0]);
        assert!(c.contains("if (param_1 > param_2)"), "{c}");
    }

    #[test]
    fn element_section_resolves_call_indirect_targets() {
        // type 0: (i32) -> i32
        // func 0 ("target"): return param_1 + 1
        // func 1 ("dispatch"): return call_indirect(type=0, table=0, idx=0)(param_1)
        // elem section (id=9): table 0 offset 0 -> [func 0]
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        wasm.extend_from_slice(&[1, 6, 1, 0x60, 1, 0x7f, 1, 0x7f]); // type 0
        wasm.extend_from_slice(&[3, 3, 2, 0, 0]); // 2 funcs of type 0
        wasm.extend_from_slice(&[7, 21, 2, 6, b't', b'a', b'r', b'g', b'e', b't', 0, 0, 8, b'd', b'i', b's', b'p', b'a', b't', b'c', b'h', 0, 1]);
        // Element section (id=9): 1 active segment, flags=0, i32.const 0 end, 1 func idx = 0
        wasm.extend_from_slice(&[9, 7, 1, 0, 0x41, 0, 0x0b, 1, 0]);
        let b0 = [0u8, 0x20, 0, 0x41, 1, 0x6a, 0x0b];
        let b1 = [0u8, 0x20, 0, 0x41, 0, 0x11, 0, 0, 0x0b];
        wasm.push(10);
        wasm.push((1 + 1 + b0.len() + 1 + b1.len()) as u8);
        wasm.push(2);
        wasm.push(b0.len() as u8);
        wasm.extend_from_slice(&b0);
        wasm.push(b1.len() as u8);
        wasm.extend_from_slice(&b1);

        let mut m = crate::analyze::empty_model();
        let opts = Options {
            job: crate::engine::Job {
                path: String::new(),
                pdb: None,
                dsym: None,
                svd: None,
                snapshot: None,
                in_process: false,
                sha256: String::new(),
                arch: None,
                base: 0,
                entries: Vec::new(),
                slice: None,
                member: None,
                scan_prologues: false,
                max_insns: 1000,
                measure: false,
                locate: false,
            },
            jobs: 1,
            timeout: std::time::Duration::from_secs(5),
            max_functions: usize::MAX,
            only: Vec::new(),
            interface_only: false,
            data_only: false,
            skip_runtime: false,
            bundle: false,
            fn_cache_dir: None,
            quiet: true,
        };
        lift_module(&wasm, &Program::default(), &opts, &mut m).unwrap();
        let disp = m.functions.iter().find(|f| f.name == "dispatch").unwrap();
        assert!(disp.calls_through_pointers);
        assert!(disp.calls.contains(&"target".to_string()), "expected call_indirect target resolved: {:?}", disp.calls);
    }

    #[test]
    fn simd_and_multivalue_blocks_lift_cleanly() {
        // type 0: (i32) -> i32
        // type 1: () -> (i32, i32)  (multi-value block signature)
        // func 0 ("simd_add"): v128.const(1..), i32x4.splat(param_1), i32x4.add, i32x4.extract_lane 0
        // func 1 ("pair_sum"): block (type 1) { i32.const 3; i32.const 4 } i32.add
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        wasm.extend_from_slice(&[1, 11, 2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 0, 2, 0x7f, 0x7f]);
        wasm.extend_from_slice(&[3, 3, 2, 0, 0]);
        wasm.extend_from_slice(&[
            7, 23, 2,
            8, b's', b'i', b'm', b'd', b'_', b'a', b'd', b'd', 0, 0,
            8, b'p', b'a', b'i', b'r', b'_', b's', b'u', b'm', 0, 1,
        ]);
        // body 0: 0 locals; v128.const (16 bytes); local.get 0; i32x4.splat (0xfd 17); i32x4.add (0xfd 174 = 0xae 0x01); extract_lane 0 (0xfd 27 0); end
        let mut b0 = vec![0u8, 0xfd, 12];
        b0.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b0.extend_from_slice(&[0x20, 0, 0xfd, 17, 0xfd, 0xae, 0x01, 0xfd, 27, 0, 0x0b]);
        // body 1: 0 locals; block (type=1); i32.const 3; i32.const 4; end; i32.add; end
        let b1 = vec![0u8, 0x02, 0x01, 0x41, 3, 0x41, 4, 0x0b, 0x6a, 0x0b];
        wasm.push(10);
        wasm.push((1 + 1 + b0.len() + 1 + b1.len()) as u8);
        wasm.push(2);
        wasm.push(b0.len() as u8);
        wasm.extend_from_slice(&b0);
        wasm.push(b1.len() as u8);
        wasm.extend_from_slice(&b1);

        let mut m = crate::analyze::empty_model();
        let opts = Options {
            job: crate::engine::Job {
                path: String::new(),
                pdb: None,
                dsym: None,
                svd: None,
                snapshot: None,
                in_process: false,
                sha256: String::new(),
                arch: None,
                base: 0,
                entries: Vec::new(),
                slice: None,
                member: None,
                scan_prologues: false,
                max_insns: 1000,
                measure: false,
                locate: false,
            },
            jobs: 1,
            timeout: std::time::Duration::from_secs(5),
            max_functions: usize::MAX,
            only: Vec::new(),
            interface_only: false,
            data_only: false,
            skip_runtime: false,
            bundle: false,
            fn_cache_dir: None,
            quiet: true,
        };
        lift_module(&wasm, &Program::default(), &opts, &mut m).unwrap();
        let simd = m.functions.iter().find(|f| f.name == "simd_add").unwrap();
        assert_eq!(simd.recovery, "complete");
        let sc = crate::emit::c::function_body(simd);
        assert!(sc.contains("v128_const") && sc.contains("i32x4_add") && sc.contains("v128_extract_lane"), "{sc}");
        let pair = m.functions.iter().find(|f| f.name == "pair_sum").unwrap();
        assert_eq!(pair.recovery, "complete");
        let pc = crate::emit::c::function_body(pair);
        assert!(pc.contains("return (t_1 + t_2)") || pc.contains("return t_1 + t_2"), "{pc}");
    }
}
