//! SysML v2 textual notation.
//!
//! Functions become action definitions. Code that only nests uses the structured `if`, `while`
//! and `loop` actions; code that jumps becomes an explicit graph of decisions and merges.
//! C operators without a counterpart in KerML are calls to the `Machine` package, which the
//! document defines itself, so the output only depends on the standard library.

use super::c;
use crate::ir::*;
use crate::lower::{self, Guard, Kind, Node, Types};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const RESERVED: &str = " about abstract accept action actor after alias all allocate allocation analysis and as assert assign assoc \
assume at attribute behavior bind binding bool boolean by calc case chains class classifier comment composite concern conjugate \
conjugates conjugation connect connection connector const constant constraint crosses datatype decide def default defined dependency \
derived difference disjoining disjoint disjoins do doc else end entry enum event exhibit exit expose expr false feature featured \
featuring filter first flow for fork frame from function hastype if implies import in include individual inout interaction interface \
intersects inv inverse inverting istype item join language library locale loop member merge message meta metaclass metadata \
multiplicity namespace new nonunique not null objective occurrence of or ordered out package parallel part perform port portion \
predicate private protected public redefines redefinition redefinitions ref references render rendering rep require requirement \
return satisfy send snapshot specialization specializes stakeholder standard state step struct subclassifier subject subset subsets \
subtype succession terminate then timeslice to transition true type typed typing unions until use var variant variation \
verification verify via view viewpoint when while xor ";

/// Names every action or part inherits, or that the document uses for itself.
const TAKEN: &[&str] = &[
    "result",
    "start",
    "done",
    "self",
    "that",
    "this",
    "Program",
    "Section",
    "System",
    "Machine",
    "Types",
    "Integer",
    "Real",
    "Boolean",
    "String",
    "Natural",
    "Rational",
    "ScalarValue",
    "ScalarValues",
];

/// Features and functions of the standard library. Actions inherit or can see them, so equal names in the
/// program would be ambiguous.
const LIBRARY: &str = "
abs accableT accept acceptable acceptActions accepted acceptedMessage acceptedTransfer accepter acceptPerformances
acceptSubactions accessedFeature accNum accT actions addNew addNewAt afterSnapshot afterValues allTrue angle any
anyTrue arccos arcsin arctan arg as assignmentActions assignments aState at before beforeTimeSlice behaviors
binaryLinkObjects binaryLinks body booleanEvaluations both boundingShapes calculations cancelObservation carrying
cartesianAngle cartesianInner cartesianNorm cartesianScalarVectorMult CartesianThreeVectorOf CartesianVectorOf
cartesianVectorScalarMult cellOrientation changeObserver changeSignal clock collect common connectors
constrainedHBLink constructorEvaluations contains containsAll controls cos cot create crosses dataValues decisions
decisionTransitions def defaultFrame defaultMonitor deferrable deg delivering denom destroy difference differencesOf
disjoint dispatchScope do dSelf each earlierFirstIncomingTransferSort earlierOccurrence effect elseClause
enactedPerformances enclosedPerformances ends endWhen entry envelopingItem envelopingShapes equals evaluations
excludes excluding excludingAt exists exit false falseEvaluations falseValue floor flows forAll forks forLoopActions
forLoops frame gcd genus guard guardConstraint guardedLink happens HappensBefore happensBeforeLinks happensDuring
HappensDuring happensWhile has hbi hbo head higher hOccurrence ifSubactions ifTest ifThenActions ifThenElseActions im
immediatePredecessors immediateSuccessors includes includesOnly including includingAt incomingHBLink
incomingTransferSort incomingTransitionTrigger index inherited initialization inner innerSpace innerSpaceDimension
innerSpaceOccurrences insideOf instant inter interdiff intersection intersectionsOf involvedObjects
involvingPerformances isCartesianZeroVector isClosed isDispatch isDuring isEmpty isInstant isMove isPush
isRunToCompletion isSolid isToTrue isTriggerAfter isTriggerDuring isUnit isZero isZeroVector items its itself joins
just justOutsideOfOccurrences largerOccurrence largerSpace last laterOccurrence Length linkObjects links
linkTriggerDuring literalBooleanEvaluations literalEvaluations literalIntegerEvaluations literalRationalEvaluations
literalStringEvaluations localClock longerOccurrence loopActions loopBack loops matingOccurrence matingOccurrences
matingSpace matingSpaceToo max maximize merges messageTransfers metadataAccessEvaluations middle min minimize minuend
minus monitor monitor1 monitor2 monitoredFeature monitoredOccurrence moving must myselfSameLife myselfSameLives
naturals no nonDoMiddle norm notEmpty notIntersection notSubtrahend nullEvaluations numer objects observation
observations observer occ occurrences on onOccurrence oSelf oSP outer outerSpace outerSpaceDimension outgoingHBLink
outsideOfOccurrences ownedActions ownedPorts ownedStates participant parts payload payloadNum performance performances
performers point point1 point2 polar portionedOccurrence portionOf portionOfLife portionWithin
positionTimePrecondition predecessors product product1 properties pushing rad rat re receiver rect reduce reject
relative replacementValues representing round runToCompletionScope same sameLifeOccurrences sameThing scalarVectorMult
select selectOne self2 selfLinks selfSameLife selfSameLives sendActions sending sendPerformances sendSubactions
sentMessage sentTransfer separateSpace separateSpaceToo sequence shape shorterOccurrence shot signal signalClock
signalCondition signalMonitor signalTime sin size smallerSpace snapshotOf snapshottedOccurrence snapshotWithin source
sourceDataValue sourceOccurrence sourceOutput sourceOutputLink sp space spaceBoundaryOf spaceBounder spaceBounderOf
spaceEnclosedOccurrences spaceInteriorOf spacePositionConstraint spaceShotOccurrence spaceShotOf
spaceShottedOccurrence spaceShotWithin spaceSlicedOccurrence spaceSliceOccurrence spaceSliceOf spaceSliceWithin
spaceTimeCoincidentOccurrences spaceTimeEnclosedOccurrences spaceTimeEnclosedPoints specializations specializes
specify sqrt startingAt startObservation starts startTimeConstraint structuredSpaceBoundary subactions subcalculations
subendshot subitems suboccurrences subp subparts subsequence substatePerformances Substring subtrahend
subtransitionPerformances successors sum sum0 superendshot superoccurrence surroundedByOccurrences surroundedSpace
surroundingSpace t1 t2 tail takes taking tan taNum target targetDataValue targetInput targetInputLink targetOccurrence
tdNum terminateActions terminateOccurrence terminateSubactions thatOccurrence thatSP thenClause things thisOccurrence
thisPerformance time timeCoincidentOccurrences timeContinuityConstraint timeEnclosedOccurrences timeFlowConstraint
timeOrderingConstraint timeSignal timeSlicedOccurrence timeSliceOccurrence timeSliceOf timeSliceWithin ToBoolean
ToComplex ToInteger ToNatural ToRational ToReal ToString touchedItem touchedItemToo touches touchesToo tp transfer
transferPayload transfers transferSource transferTarget transition transitionActions transitionLink
transitionLinkSource transitionLinkTarget transitions trigger triggerAfter triggerTarget true trueEvaluations
trueValue union unionsOf universalClock untilDecision untilTest values VectorOf vectorScalarDiv vectorScalarMult voids
wait whileDecision whileLoop whileLoopActions whileLoops whileTest within withinBoth withoutOccurrences
zeroDisplacementConstraint";

const MACHINE: &str = r#"    package Machine {
        doc /* C operators that KerML lacks. Integers are exact here; storing a value in a typed attribute,
             * parameter or memory keeps the low bits that fit the type (two's complement for signed types).
             * Inside an expression, wrap-around of unsigned values is written out with toUnsigned; signed
             * values and addresses do not overflow in a correct program. */
        calc def quotient { doc /* a / b, rounded towards zero */ in a : Integer; in b : Integer; return : Integer; }
        calc def remainder { doc /* a - quotient(a, b) * b */ in a : Integer; in b : Integer; return : Integer; }
        calc def bitAnd { in a : Integer; in b : Integer; return : Integer; }
        calc def bitOr { in a : Integer; in b : Integer; return : Integer; }
        calc def bitXor { in a : Integer; in b : Integer; return : Integer; }
        calc def bitNot { in a : Integer; return : Integer; }
        calc def shiftLeft { in a : Integer; in count : Integer; return : Integer; }
        calc def shiftRight { doc /* floor(a / 2 ** count); keeps the sign of negative values */ in a : Integer; in count : Integer; return : Integer; }
        calc def toUnsigned { doc /* a modulo 2 ** bits */ in a : Integer; in bits : Integer; return : Integer; }
        calc def toSigned { doc /* the low bits of a as a two's complement number */ in a : Integer; in bits : Integer; return : Integer; }
        calc def truncate { doc /* rounds towards zero */ in a : Real; return : Integer; }
        calc def toReal { in a : Integer; return : Real; }
        calc def infinity { return : Real; }
        calc def notANumber { return : Real; }
        calc def load { doc /* unsigned integer stored in memory, in the byte order of the program */ in address : Integer; in bytes : Integer; return : Integer; }
        calc def loadReal { doc /* IEEE 754 number stored in memory */ in address : Integer; in bytes : Integer; return : Real; }
        calc def addressOf { doc /* address of a named function or variable */ in name : String; return : Integer; }
        calc def literal { doc /* address of a constant, zero terminated string */ in text : String; return : Integer; }
        calc def bytesOf { doc /* bytes offset .. offset + count of a value, in memory order */ in a : Integer; in offset : Integer; in count : Integer; return : Integer; }
        calc def withBytes { doc /* a with some of its bytes replaced */ in a : Integer; in offset : Integer; in count : Integer; in value : Integer; return : Integer; }
        calc def fieldOffset { doc /* position of a member in a structure */ in name : String; return : Integer; }
        calc def unmodelled { doc /* an expression the analysis could not interpret, as text */ in text : String; return : Integer; }
        action def Store { doc /* writes a value to memory */ in address : Integer; in bytes : Integer; in value : ScalarValue; }
        action def Unmodelled { doc /* a statement the analysis could not interpret, as text */ in text : String; }
"#;

pub fn quote(name: &str) -> String {
    let plain = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !RESERVED.contains(&format!(" {name} "));
    if plain {
        return name.to_string();
    }
    let mut o = String::from("'");
    for c in name.chars() {
        match c {
            '\'' => o.push_str("\\'"),
            '\\' => o.push_str("\\\\"),
            c if c.is_control() => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o + "'"
}

fn string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            // KerML has no numeric escapes; use the visible symbol of the control character.
            c if (c as u32) < 0x20 => o.push(char::from_u32(0x2400 + c as u32).unwrap()),
            c if c.is_control() => o.push('\u{fffd}'),
            c => o.push(c),
        }
    }
    o + "\""
}

fn comment(s: &str) -> String {
    s.replace("*/", "* /").chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn doc(o: &mut String, pad: &str, lines: &[String]) {
    match lines {
        [] => {}
        [l] => {
            let _ = writeln!(o, "{pad}doc /* {} */", comment(l));
        }
        _ => {
            let _ = writeln!(o, "{pad}doc /* {}", comment(&lines[0]));
            for l in &lines[1..] {
                let _ = writeln!(o, "{pad}     * {}", comment(l));
            }
            let _ = writeln!(o, "{pad}     */");
        }
    }
}

/// Gives every name a unique identifier within one namespace.
#[derive(Default)]
struct Names {
    used: BTreeSet<String>,
    map: BTreeMap<String, String>,
}

impl Names {
    fn add(&mut self, name: &str) -> String {
        let mut n = name.to_string();
        while !self.used.insert(n.clone()) {
            n.push('_');
        }
        let q = quote(&n);
        self.map.insert(name.to_string(), q.clone());
        q
    }
}

struct Action {
    parameters: Vec<(String, String)>,
    optional_from: usize,
    returns: Option<String>,
    doc: Vec<String>,
}

struct Emitter<'a> {
    m: &'a Model,
    /// Functions and globals of the program.
    names: BTreeMap<String, String>,
    /// Largest number of arguments of the calls to each function, and whether a result is used.
    seen: BTreeMap<String, (usize, bool)>,
    /// Qualified names of the imported functions.
    imports: BTreeMap<String, String>,
    fn_index: std::collections::HashMap<&'a str, usize>,
    import_index: std::collections::HashMap<&'a str, usize>,
    sizes: std::sync::Arc<BTreeMap<String, u64>>,
    returns: std::sync::Arc<BTreeMap<String, String>>,
    fields: std::sync::Arc<lower::FieldMap>,
    /// Types the document refers to.
    types: BTreeSet<String>,
    /// Processor primitives and the largest number of arguments seen.
    primitives: BTreeMap<String, usize>,
    /// Largest number of arguments of a call through a pointer.
    pointer_calls: Option<usize>,
}

/// State while writing one function.
struct Body<'e, 'a, 't> {
    e: &'e mut Emitter<'a>,
    types: Types<'t>,
    names: BTreeMap<String, String>,
    used: BTreeSet<String>,
    calls: usize,
    stores: usize,
}

/// An expression, what it yields, and whether it needs no parentheses.
type Text = (String, Kind, bool);

fn as_number(t: Text) -> Text {
    match &t {
        (s, Kind::Bool, _) if s == "true" => ("1".into(), Kind::Unsigned, true),
        (s, Kind::Bool, _) if s == "false" => ("0".into(), Kind::Unsigned, true),
        (_, Kind::Bool, _) => (format!("if {} ? 1 else 0", wrap(&t)), Kind::Unsigned, false),
        _ => t,
    }
}

fn wrap(t: &Text) -> String {
    if t.2 {
        t.0.clone()
    } else {
        format!("({})", t.0)
    }
}

impl Body<'_, '_, '_> {
    fn step_name(&mut self, prefix: char, index: usize) -> String {
        let mut n = format!("{prefix}{index}");
        while !self.used.insert(n.clone()) {
            n.push('_');
        }
        n
    }

    fn name(&self, n: &str) -> String {
        self.names.get(n).or_else(|| self.e.names.get(n)).cloned().unwrap_or_else(|| quote(n))
    }

    fn num(&mut self, e: &Expr) -> Text {
        let t = self.expr(e);
        as_number(t)
    }

    fn boolean(&mut self, e: &Expr) -> Text {
        let t = self.expr(e);
        self.as_boolean(e, t)
    }

    fn as_boolean(&self, e: &Expr, t: Text) -> Text {
        if t.1 == Kind::Bool {
            return t;
        }
        (format!("{} != 0", wrap(&self.settle(e, t))), Kind::Bool, false)
    }

    fn integer(&mut self, e: &Expr) -> Text {
        match self.num(e) {
            t if t.1 == Kind::Real => (format!("truncate({})", t.0), Kind::Signed, true),
            t => t,
        }
    }

    /// Is the exact value also the value the processor computes?
    fn fits(&self, e: &Expr) -> bool {
        match e {
            Expr::Binary { op: "+" | "-" | "*" | "<<", .. } | Expr::Unary { op: "-" | "~", .. } => {
                let ty = self.types.of(e);
                self.types.kind(&ty) != Kind::Unsigned || ty == "unknown"
            }
            Expr::Binary { op: "&", left, right } => self.fits(left) || self.fits(right),
            Expr::Binary { op: "|" | "^", left, right } => self.fits(left) && self.fits(right),
            Expr::Choose { then, otherwise, .. } => self.fits(then) && self.fits(otherwise),
            _ => true,
        }
    }

    /// `t`, the text of `e`, with unsigned wrap-around applied, for operators that see the high bits.
    fn settle(&self, e: &Expr, t: Text) -> Text {
        let t = as_number(t);
        if t.1 == Kind::Real || self.fits(e) {
            return t;
        }
        let bits = self.size(Some(self.types.of(e))) * 8;
        (format!("toUnsigned({}, {bits})", t.0), Kind::Unsigned, true)
    }

    fn real(&mut self, e: &Expr) -> Text {
        let t = self.expr(e);
        self.as_real(e, t)
    }

    fn as_real(&self, e: &Expr, t: Text) -> Text {
        match self.settle(e, t) {
            t if t.1 == Kind::Real => t,
            t => (format!("toReal({})", t.0), Kind::Real, true),
        }
    }
    /// The value of `e` as something of type `ty`.
    fn coerced(&mut self, e: &Expr, ty: &str) -> String {
        match self.types.kind(ty) {
            _ if ty == "unknown" => {
                let t = self.num(e);
                self.settle(e, t).0
            }
            Kind::Bool => self.boolean(e).0,
            Kind::Real => self.real(e).0,
            _ => {
                let t = self.integer(e);
                let widening = self.types.size(ty).is_none_or(|dst| dst > self.size(Some(self.types.of(e))));
                if widening && !self.fits(e) {
                    self.settle(e, t).0
                } else {
                    t.0
                }
            }
        }
    }

    fn size(&self, ty: Option<String>) -> u64 {
        ty.and_then(|t| self.types.size(&t)).unwrap_or(1).max(1)
    }

    /// `index * size`, simplified when both are known.
    fn scaled(&mut self, index: &Expr, size: u64) -> Text {
        if let (Expr::Int(n), true) = (index, size > 1) {
            if let Some(v) = n.parse::<u128>().ok().and_then(|n| n.checked_mul(size as u128)) {
                return (v.to_string(), Kind::Unsigned, true);
            }
        }
        let i = self.integer(index);
        if size == 1 {
            i
        } else {
            (format!("{} * {size}", wrap(&i)), i.1, false)
        }
    }

    /// Address of something that is stored in memory.
    fn address(&mut self, e: &Expr) -> String {
        match e {
            Expr::Deref(p) => self.integer(p).0,
            Expr::Index { base, index } => {
                let ty = self.types.of(base);
                let b = if lower::is_array(&ty) { (self.address(base), Kind::Pointer, false) } else { self.integer(base) };
                let size = self.size(lower::pointee(&ty));
                let i = self.scaled(index, size);
                if i.0 == "0" {
                    b.0
                } else {
                    format!("{} + {}", wrap_sum(&b), wrap(&i))
                }
            }
            Expr::Field { base, field, arrow } => {
                let b = if *arrow { self.integer(base) } else { (self.address(base), Kind::Pointer, false) };
                if let Some((_, off)) = self.types.field_info(base, field, *arrow) {
                    if off == 0 {
                        b.0
                    } else {
                        format!("{} + {off}", wrap_sum(&b))
                    }
                } else {
                    format!("{} + fieldOffset({})", wrap_sum(&b), string(field))
                }
            }
            Expr::Part { base, offset, .. } => {
                let b = self.address(base);
                if *offset == 0 {
                    b
                } else {
                    format!("{} + {offset}", wrap_sum(&(b, Kind::Pointer, false)))
                }
            }
            Expr::Cast { value, .. } => self.address(value),
            Expr::Var(n) | Expr::Global(n) | Expr::Function(n) => format!("addressOf({})", string(n)),
            Expr::Text(t) => format!("literal({})", string(t)),
            e => format!("unmodelled({})", string(&format!("&{}", c::expr(e)))),
        }
    }

    fn load(&mut self, e: &Expr) -> Text {
        let ty = self.types.of(e);
        let a = self.address(e);
        if lower::is_array(&ty) {
            return (a, Kind::Pointer, false);
        }
        let n = self.size(Some(ty.clone()));
        match self.types.kind(&ty) {
            Kind::Real => (format!("loadReal({a}, {n})"), Kind::Real, true),
            Kind::Signed => (format!("toSigned(load({a}, {n}), {})", n * 8), Kind::Signed, true),
            Kind::Bool => (format!("load({a}, {n}) != 0"), Kind::Bool, false),
            k => (format!("load({a}, {n})"), k, true),
        }
    }

    fn expr(&mut self, e: &Expr) -> Text {
        match e {
            Expr::Var(n) | Expr::Global(n) => {
                let ty = self.types.of(e);
                if lower::is_array(&ty) {
                    return (format!("addressOf({})", string(n)), Kind::Pointer, true);
                    // arrays decay
                }
                (self.name(n), self.types.kind(&ty), true)
            }
            Expr::Function(n) => (format!("addressOf({})", string(n)), Kind::Pointer, true),
            Expr::Int(n) => (n.clone(), Kind::Signed, true),
            Expr::Real(r) => {
                let t = match r.trim_start_matches('-') {
                    "INFINITY" => "infinity()".to_string(),
                    "NAN" => "notANumber()".to_string(),
                    t => t.strip_suffix('.').map_or(t.to_string(), |t| format!("{t}.0")),
                };
                if r.starts_with('-') {
                    (format!("-{t}"), Kind::Real, false)
                } else {
                    (t, Kind::Real, true)
                }
            }
            Expr::Text(t) => (format!("literal({})", string(t)), Kind::Pointer, true),
            Expr::Bool(b) => (b.to_string(), Kind::Bool, true),
            Expr::Unary { op, value } => match *op {
                "!" => {
                    let t = self.boolean(value);
                    (format!("not {}", wrap(&t)), Kind::Bool, false)
                }
                "~" => (format!("bitNot({})", self.integer(value).0), self.types.kind(&self.types.of(value)), true),
                _ => {
                    let t = self.num(value);
                    (format!("-{}", wrap(&t)), if t.1 == Kind::Real { t.1 } else { Kind::Signed }, false)
                }
            },
            Expr::Binary { op, left, right } => self.binary(op, left, right),
            Expr::Call(c) => self.primitive(c),
            Expr::Deref(_) | Expr::Index { .. } | Expr::Field { .. } => self.load(e),
            Expr::AddressOf(v) => (self.address(v), Kind::Pointer, false),
            Expr::Part { base, offset, size } => match &**base {
                Expr::Deref(_) | Expr::Index { .. } | Expr::Field { .. } => self.load(e),
                b => (format!("bytesOf({}, {offset}, {size})", self.integer(b).0), Kind::Unsigned, true),
            },
            Expr::Cast { to, value } => self.cast(to, value),
            Expr::Choose { condition, then, otherwise } => {
                let condition = self.boolean(condition);
                let (a, b) = (self.expr(then), self.expr(otherwise));
                let (a, b) = match (a.1, b.1) {
                    (Kind::Bool, Kind::Bool) => (a, b),
                    (Kind::Real, _) | (_, Kind::Real) => (self.as_real(then, a), self.as_real(otherwise, b)),
                    _ => (as_number(a), as_number(b)),
                };
                (format!("if {} ? {} else {}", wrap(&condition), wrap(&a), wrap(&b)), a.1, false)
            }
            Expr::After { value, .. } => self.expr(value),
            Expr::Raw(t) => (format!("unmodelled({})", string(t)), Kind::Unsigned, true),
        }
    }

    fn cast(&mut self, to: &str, value: &Expr) -> Text {
        let kind = self.types.kind(to);
        let from = self.types.of(value);
        let raw = self.expr(value);
        let v = as_number(raw.clone());
        match (kind, v.1) {
            (Kind::Real, Kind::Real) => v,
            (Kind::Real, _) => self.as_real(value, raw),
            (Kind::Bool, _) => self.as_boolean(value, raw),
            (_, Kind::Real) => (format!("truncate({})", v.0), Kind::Signed, true),
            (Kind::Pointer, _) => (v.0, Kind::Pointer, v.2),
            _ if to == "unknown" || to == "code" || to == "void" => v,
            _ => {
                let bits = self.size(Some(to.to_string())) * 8;
                if let Ok(n) = v.0.parse::<u128>() {
                    let limit = bits - (kind == Kind::Signed) as u64;
                    if limit >= 128 || n < 1u128 << limit {
                        return (v.0, kind, true);
                    }
                }
                // Widening keeps the value unless a negative number becomes unsigned.
                let from_kind = self.types.kind(&from);
                let wider = from != "unknown" && self.types.size(&from).is_some_and(|n| n * 8 < bits || n * 8 == bits && from_kind == kind);
                if from_kind == Kind::Bool || wider && !(from_kind == Kind::Signed && kind == Kind::Unsigned) {
                    let v = self.settle(value, raw);
                    return (v.0, kind, v.2);
                }
                (format!("{}({}, {bits})", if kind == Kind::Signed { "toSigned" } else { "toUnsigned" }, v.0), kind, true)
            }
        }
    }

    fn binary(&mut self, op: &str, left: &Expr, right: &Expr) -> Text {
        if op == "&&" || op == "||" {
            let (l, r) = (self.boolean(left), self.boolean(right));
            return (format!("{} {} {}", wrap(&l), if op == "&&" { "and" } else { "or" }, wrap(&r)), Kind::Bool, false);
        }
        let comparison = matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=");
        let (lt, rt) = (self.types.of(left), self.types.of(right));
        // C scales what is added to a pointer by the size of the elements.
        if matches!(op, "+" | "-") {
            let (lp, rp) = (lower::pointee(&lt), lower::pointee(&rt));
            match (lp, rp) {
                (Some(p), None) => {
                    let n = self.size(Some(p));
                    let (l, r) = (self.integer(left), self.scaled(right, n));
                    return (format!("{} {op} {}", wrap(&l), wrap(&r)), Kind::Pointer, false);
                }
                (None, Some(p)) if op == "+" => {
                    let n = self.size(Some(p));
                    let (l, r) = (self.scaled(left, n), self.integer(right));
                    return (format!("{} + {}", wrap(&l), wrap(&r)), Kind::Pointer, false);
                }
                (Some(p), Some(_)) if op == "-" => {
                    let n = self.size(Some(p));
                    let (l, r) = (self.integer(left), self.integer(right));
                    let d = format!("{} - {}", wrap(&l), wrap(&r));
                    return if n == 1 { (d, Kind::Signed, false) } else { (format!("quotient({d}, {n})"), Kind::Signed, true) };
                }
                _ => {}
            }
        }
        let (l, r) = (self.expr(left), self.expr(right));
        if comparison && l.1 == Kind::Bool && r.1 == Kind::Bool {
            return (format!("{} {op} {}", wrap(&l), wrap(&r)), Kind::Bool, false);
        }
        let real = l.1 == Kind::Real || r.1 == Kind::Real;
        let (mut l, mut r) = match op {
            _ if real => (self.as_real(left, l), self.as_real(right, r)),
            "/" | "%" => (self.settle(left, l), self.settle(right, r)),
            ">>" => (self.settle(left, l), as_number(r)),
            _ if comparison => (self.settle(left, l), self.settle(right, r)),
            _ => (as_number(l), as_number(r)),
        };
        // C usual arithmetic conversions: when a signed and unsigned integer meet in a comparison,
        // division or remainder, the signed operand converts to unsigned if its type is no wider.
        if !real && (comparison || matches!(op, "/" | "%")) {
            let ls = self.types.size(&lt).unwrap_or(4).max(4);
            let rs = self.types.size(&rt).unwrap_or(4).max(4);
            let nonneg_lit = |e: &Expr, t: &Text| matches!(e, Expr::Int(_)) && !t.0.starts_with('-');
            if l.1 == Kind::Signed && r.1 == Kind::Unsigned && rs >= ls && !nonneg_lit(left, &l) {
                l = (format!("toUnsigned({}, {})", l.0, rs * 8), Kind::Unsigned, true);
            } else if r.1 == Kind::Signed && l.1 == Kind::Unsigned && ls >= rs && !nonneg_lit(right, &r) {
                r = (format!("toUnsigned({}, {})", r.0, ls * 8), Kind::Unsigned, true);
            }
        }
        let kind = if comparison {
            Kind::Bool
        } else if real {
            Kind::Real
        } else if l.1 == Kind::Unsigned || r.1 == Kind::Unsigned {
            Kind::Unsigned
        } else {
            Kind::Signed
        };
        let function = match op {
            "/" if !real => "quotient",
            "%" => "remainder",
            "&" => "bitAnd",
            "|" => "bitOr",
            "^" => "bitXor",
            "<<" => "shiftLeft",
            ">>" => "shiftRight",
            _ => return (format!("{} {op} {}", wrap(&l), wrap(&r)), kind, false),
        };
        (format!("{function}({}, {})", l.0, r.0), if op == "<<" || op == ">>" { l.1 } else { kind }, true)
    }

    fn primitive(&mut self, call: &Call) -> Text {
        let Target::Primitive(n) = &call.target else {
            return (format!("unmodelled({})", string(&c::call(call))), Kind::Unsigned, true);
        };
        let seen = self.e.primitives.entry(n.clone()).or_default();
        *seen = (*seen).max(call.arguments.len());
        let args: Vec<String> = call.arguments.iter().map(|a| self.num(a).0).collect();
        let kind = match n.trim_end_matches(|c: char| c.is_ascii_digit()) {
            "CARRY" | "SCARRY" | "SBORROW" | "NAN" => Kind::Bool,
            "ABS" | "SQRT" | "CEIL" | "FLOOR" | "ROUND" | "INT2FLOAT" | "FLOAT2FLOAT" => Kind::Real,
            _ => Kind::Unsigned,
        };
        (format!("Processor::{}({})", quote(n), args.join(", ")), kind, true)
    }

    /// Writes a call as an action and returns its name.
    fn call(&mut self, call: &Call, pad: &str, then: &str, o: &mut String) -> String {
        self.calls += 1;
        let name = self.step_name('c', self.calls);
        let mut inputs = Vec::new();
        let target = match &call.target {
            Target::Function(n) => self.name(n),
            Target::Import(n) => self.e.imports.get(n).cloned().unwrap_or_else(|| quote(n)),
            Target::Primitive(n) => {
                let seen = self.e.primitives.entry(n.clone()).or_default();
                *seen = (*seen).max(call.arguments.len());
                format!("Processor::{}", quote(n))
            }
            Target::Pointer(p) => {
                let seen = self.e.pointer_calls.get_or_insert(0);
                *seen = (*seen).max(call.arguments.len());
                inputs.push(format!("in target = {};", self.integer(p).0));
                "Processor::CallThroughPointer".into()
            }
        };
        let formal: Vec<(String, String)> = self.e.formal(&call.target);
        for (i, a) in call.arguments.iter().enumerate() {
            let (n, v) = match formal.get(i) {
                Some((n, ty)) => (n.clone(), self.coerced(a, ty)),
                None => (format!("a{}", i + 1), self.num(a).0),
            };
            inputs.push(format!("in {n} = {v};"));
        }
        let body = if inputs.is_empty() { ";".to_string() } else { format!(" {{ {} }}", inputs.join(" ")) };
        let _ = writeln!(o, "{pad}{then}action {name} : {target}{body}");
        name
    }

    /// Writes the call inside a value, if there is one, and returns the value without it.
    fn extract(&mut self, e: &Expr, pad: &str, then: &mut &str, o: &mut String) -> Expr {
        match e {
            Expr::Call(c) if !matches!(&c.target, Target::Primitive(n) if lower::is_pure(n)) => {
                let ty = self.types.of(e);
                let name = self.call(c, pad, then, o);
                *then = "then ";
                let value = format!("{name}.result");
                self.names.insert(value.clone(), value.clone());
                self.types.vars.insert(value.clone(), ty);
                Expr::Var(value)
            }
            Expr::Cast { to, value } => Expr::Cast { to: to.clone(), value: Box::new(self.extract(value, pad, then, o)) },
            e => e.clone(),
        }
    }

    fn assign(&mut self, target: &Expr, value: &Expr, pad: &str, then: &str, o: &mut String) {
        match target {
            Expr::Var(n) | Expr::Global(n) if !lower::is_array(&self.types.of(target)) => {
                let ty = self.types.of(target);
                let v = self.coerced(value, &ty);
                let _ = writeln!(o, "{pad}{then}assign {} := {v};", self.name(n));
            }
            Expr::Part { base, offset, size } if matches!(**base, Expr::Var(_) | Expr::Global(_)) => {
                let (b, v) = (self.expr(base).0, self.integer(value).0);
                let _ = writeln!(o, "{pad}{then}assign {b} := withBytes({b}, {offset}, {size}, {v});");
            }
            Expr::Cast { value: inner, .. } if matches!(**inner, Expr::Var(_) | Expr::Global(_)) => self.assign(inner, value, pad, then, o),
            Expr::Raw(_) => {
                let text = c::simple(&Stmt::Assign { target: target.clone(), value: value.clone() });
                self.unmodelled(&text, pad, then, o);
            }
            t => {
                let ty = self.types.of(t);
                let n = self.size(Some(ty.clone()));
                let (a, v) = (self.address(t), self.coerced(value, &ty));
                self.stores += 1;
                let sname = self.step_name('s', self.stores);
                let _ = writeln!(o, "{pad}{then}action {sname} : Store {{ in address = {a}; in bytes = {n}; in value = {v}; }}");
            }
        }
    }

    fn unmodelled(&mut self, text: &str, pad: &str, then: &str, o: &mut String) {
        self.stores += 1;
        let sname = self.step_name('s', self.stores);
        let _ = writeln!(o, "{pad}{then}action {sname} : Unmodelled {{ in text = {}; }}", string(text));
    }

    /// A statement without control flow.
    fn step(&mut self, s: &Stmt, returns: &str, pad: &str, mut then: &'static str, o: &mut String) {
        match s {
            Stmt::Assign { target, value } => {
                let v = self.extract(value, pad, &mut then, o);
                self.assign(target, &v, pad, then, o);
            }
            Stmt::Call(c) => {
                self.call(c, pad, then, o);
            }
            Stmt::Return(Some(e)) => {
                let v = self.extract(e, pad, &mut then, o);
                let v = self.coerced(&v, returns);
                let _ = writeln!(o, "{pad}{then}assign result := {v};");
            }
            Stmt::Return(None) => {}
            Stmt::Raw(t) => self.unmodelled(t, pad, then, o),
            s => self.unmodelled(&c::simple(s), pad, then, o),
        }
    }

    fn equals(&mut self, value: &Text, values: &[Expr]) -> String {
        let tests: Vec<String> = values
            .iter()
            .map(|v| {
                let v = self.integer(v);
                format!("{} == {}", wrap(value), wrap(&v))
            })
            .collect();
        match &tests[..] {
            [t] => t.clone(),
            _ => tests.iter().map(|t| format!("({t})")).collect::<Vec<_>>().join(" or "),
        }
    }

    fn structured(&mut self, body: &[Stmt], returns: &str, depth: usize, mut then: &'static str, o: &mut String) {
        let pad = "    ".repeat(depth);
        for s in body {
            let before = o.len();
            match s {
                Stmt::If { condition, then: yes, otherwise } => {
                    let _ = write!(o, "{pad}{then}");
                    let c = self.boolean(condition).0;
                    self.branch(&c, yes, otherwise, returns, depth, o);
                }
                Stmt::While { condition, body } => {
                    let _ = writeln!(o, "{pad}{then}while {} {{", self.boolean(condition).0);
                    self.structured(body, returns, depth + 1, "", o);
                    let _ = writeln!(o, "{pad}}}");
                }
                Stmt::DoWhile { body, condition } => {
                    let _ = writeln!(o, "{pad}{then}loop {{");
                    self.structured(body, returns, depth + 1, "", o);
                    let c = self.boolean(condition);
                    let _ = writeln!(o, "{pad}}} until not {};", wrap(&c));
                }
                Stmt::Switch { value, cases } => {
                    let default = cases.iter().find(|c| c.values.is_empty()).map_or(&[][..], |c| &c.body);
                    let listed: Vec<&Case> = cases.iter().filter(|c| !c.values.is_empty()).collect();
                    if listed.is_empty() {
                        self.structured(default, returns, depth, then, o);
                    } else {
                        let v = self.integer(value);
                        let _ = write!(o, "{pad}{then}");
                        for (i, c) in listed.iter().enumerate() {
                            let test = self.equals(&v, &c.values);
                            let _ = writeln!(o, "{}if {test} {{", if i > 0 { " else " } else { "" });
                            self.structured(&c.body, returns, depth + 1, "", o);
                            let _ = write!(o, "{pad}}}");
                        }
                        if !default.is_empty() {
                            let _ = writeln!(o, " else {{");
                            self.structured(default, returns, depth + 1, "", o);
                            let _ = write!(o, "{pad}}}");
                        }
                        let _ = writeln!(o);
                    }
                }
                s => self.step(s, returns, &pad, then, o),
            }
            if o.len() > before {
                then = "then ";
            }
        }
    }

    fn branch(&mut self, condition: &str, yes: &[Stmt], no: &[Stmt], returns: &str, depth: usize, o: &mut String) {
        let pad = "    ".repeat(depth);
        let _ = writeln!(o, "if {condition} {{");
        self.structured(yes, returns, depth + 1, "", o);
        let _ = write!(o, "{pad}}}");
        match no {
            [] => {}
            [Stmt::If { condition, then, otherwise }] => {
                let _ = write!(o, " else ");
                let c = self.boolean(condition).0;
                return self.branch(&c, then, otherwise, returns, depth, o);
            }
            _ => {
                let _ = writeln!(o, " else {{");
                self.structured(no, returns, depth + 1, "", o);
                let _ = write!(o, "{pad}}}");
            }
        }
        let _ = writeln!(o);
    }

    fn graph(&mut self, g: &lower::Graph, returns: &str, pad: &str, o: &mut String) {
        let mut incoming = vec![0usize; g.nodes.len()];
        incoming[g.start] += 1;
        for (_, t) in g.edges.iter().flatten() {
            incoming[*t] += 1;
        }
        let mut own_names = Vec::with_capacity(g.nodes.len());
        let mut merge_names = vec![String::new(); g.nodes.len()];
        for (i, node) in g.nodes.iter().enumerate() {
            let p = match node {
                Node::Block(_) => 'b',
                Node::Merge => 'm',
                _ => 'd',
            };
            let own = self.step_name(p, i + 1);
            if *node == Node::Merge {
                merge_names[i] = own.clone();
            } else if incoming[i] > 1 {
                merge_names[i] = self.step_name('m', i + 1);
            }
            own_names.push(own);
        }
        // An action waits for all its predecessors, so paths have to be merged in front of it.
        let entry = |n: usize| if incoming[n] > 1 { &merge_names[n] } else { &own_names[n] };
        let _ = writeln!(o, "{pad}first start then {};", entry(g.start));
        for (i, node) in g.nodes.iter().enumerate() {
            let name = own_names[i].clone();
            if incoming[i] > 1 || *node == Node::Merge {
                let _ = writeln!(o, "{pad}merge {};", merge_names[i]);
                if *node != Node::Merge {
                    let _ = writeln!(o, "{pad}first {} then {name};", merge_names[i]);
                }
            }
            match node {
                Node::Block(list) => {
                    let mut text = String::new();
                    let mut then = "";
                    for s in list {
                        let before = text.len();
                        self.step(s, returns, &format!("{pad}    "), then, &mut text);
                        if text.len() > before {
                            then = "then ";
                        }
                    }
                    if text.is_empty() {
                        let _ = writeln!(o, "{pad}action {name};");
                    } else {
                        let _ = writeln!(o, "{pad}action {name} {{\n{text}{pad}}}");
                    }
                }
                Node::Decision(c) => {
                    let c = self.boolean(c);
                    let _ = writeln!(o, "{pad}decide {name};");
                    for (guard, t) in &g.edges[i] {
                        let test = if *guard == Guard::True { c.0.clone() } else { format!("not {}", wrap(&c)) };
                        let _ = writeln!(o, "{pad}first {name} if {test} then {};", entry(*t));
                    }
                    continue;
                }
                Node::Switch(v) => {
                    let v = self.integer(v);
                    let _ = writeln!(o, "{pad}decide {name};");
                    let mut all = Vec::new();
                    for (guard, t) in &g.edges[i] {
                        let test = match guard {
                            Guard::Values(values) => {
                                all.extend(values.iter().cloned());
                                self.equals(&v, values)
                            }
                            _ if all.is_empty() => "true".to_string(),
                            _ => format!("not ({})", self.equals(&v, &all)),
                        };
                        let _ = writeln!(o, "{pad}first {name} if {test} then {};", entry(*t));
                    }
                    continue;
                }
                Node::Merge => {}
            }
            match g.edges[i].first() {
                Some((_, t)) => {
                    let _ = writeln!(o, "{pad}first {name} then {};", entry(*t));
                }
                None => {
                    let _ = writeln!(o, "{pad}first {name} then done;");
                }
            }
        }
    }
}

/// Parentheses are not needed for sums that start with a sum.
fn wrap_sum(t: &Text) -> String {
    if t.0.contains(" ? ") {
        wrap(t)
    } else {
        t.0.clone()
    }
}

impl<'a> Emitter<'a> {
    fn new(m: &'a Model) -> Self {
        let mut names = Names::default();
        names.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        names.used.extend(MACHINE.split(" def ").skip(1).filter_map(|p| p.split(' ').next()).map(String::from));
        for f in &m.functions {
            names.add(&f.name);
        }
        for g in &m.globals {
            names.add(&g.name);
        }
        let seen = call_sites(m);
        for (n, _) in &seen {
            if !names.map.contains_key(n) && !m.imports.iter().any(|i| i.name == *n) {
                names.add(n);
            }
        }
        let mut returns = BTreeMap::new();
        for i in &m.imports {
            if let Some(r) = &i.returns {
                returns.insert(i.name.clone(), r.clone());
            }
        }
        for f in &m.functions {
            returns.insert(f.name.clone(), f.returns.clone());
        }
        let fn_index = m.functions.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
        let import_index = m.imports.iter().enumerate().map(|(i, x)| (x.name.as_str(), i)).collect();
        let mut e = Emitter {
            m,
            names: names.map,
            seen,
            imports: BTreeMap::new(),
            fn_index,
            import_index,
            sizes: std::sync::Arc::new(m.types.iter().map(|t| (t.name.clone(), t.size)).collect()),
            returns: std::sync::Arc::new(returns),
            fields: std::sync::Arc::new(lower::build_field_map(&m.types)),
            types: BTreeSet::new(),
            primitives: BTreeMap::new(),
            pointer_calls: None,
        };
        for (package, list) in e.libraries() {
            for i in list {
                e.imports.insert(i.name.clone(), format!("{}::{}", quote(&package), quote(&i.name)));
            }
        }
        e
    }

    /// Imports by providing library; package names cannot clash with the document's own.
    fn libraries(&self) -> BTreeMap<String, Vec<&'a Import>> {
        let mut out: BTreeMap<String, Vec<&Import>> = BTreeMap::new();
        for i in &self.m.imports {
            let l = i.library.clone().unwrap_or_else(|| "External".into());
            let own = TAKEN.contains(&l.as_str()) || l == "Processor" || self.names.contains_key(&l);
            out.entry(if own { format!("{l} library") } else { l }).or_default().push(i);
        }
        out
    }

    fn ty(&mut self, ty: &str) -> String {
        self.types.insert(ty.to_string());
        let q = quote(ty);
        // A function or variable of the program would hide a type of the same name.
        if self.names.contains_key(ty) || TAKEN.contains(&ty) {
            format!("Types::{q}")
        } else {
            q
        }
    }

    fn import_action(&self, i: &Import) -> Action {
        let variadic = i.parameters.last().is_some_and(|p| p == "...");
        let fixed = i.parameters.len() - variadic as usize;
        let mut parameters: Vec<(String, String)> =
            i.parameters[..fixed].iter().enumerate().map(|(k, t)| (format!("a{}", k + 1), t.clone())).collect();
        for k in fixed..i.arity.unwrap_or(0) {
            parameters.push((format!("a{}", k + 1), "unknown".into()));
        }
        let mut doc = Vec::new();
        doc.extend(i.demangled.clone());
        if i.returns.is_none() {
            doc.push("Signature inferred from the call sites.".into());
        } else if variadic {
            doc.push("Takes further arguments after the fixed ones.".into());
        }
        Action {
            parameters,
            optional_from: if i.returns.is_some() { fixed } else { 0 },
            returns: Some(i.returns.clone().unwrap_or_else(|| "unknown".into()))
                .filter(|r| r != "void" || self.seen.get(&i.name).is_some_and(|s| s.1)),
            doc,
        }
    }

    /// Parameter names and types of a call target.
    fn formal(&self, t: &Target) -> Vec<(String, String)> {
        match t {
            Target::Function(n) => match self.fn_index.get(n.as_str()).map(|&i| &self.m.functions[i]) {
                Some(f) => parameter_names(f).into_iter().zip(&f.parameters).map(|(n, p)| (n, p.ty.clone())).collect(),
                None => Vec::new(),
            },
            Target::Import(n) => self.import_index.get(n.as_str()).map(|&i| self.import_action(&self.m.imports[i]).parameters).unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn action(&mut self, name: &str, a: &Action, pad: &str, o: &mut String) {
        let _ = writeln!(o, "{pad}action def {name} {{");
        let inner = format!("{pad}    ");
        doc(o, &inner, &a.doc);
        for (i, (n, t)) in a.parameters.iter().enumerate() {
            let t = self.ty(t);
            let _ = writeln!(o, "{inner}in {n} : {t}{};", if i >= a.optional_from { " [0..1]" } else { "" });
        }
        if let Some(r) = &a.returns {
            let r = self.ty(r);
            let _ = writeln!(o, "{inner}out result : {r};");
        }
        let _ = writeln!(o, "{pad}}}");
    }

    fn function(&mut self, f: &Function, pre: Option<LoweredBody>, o: &mut String) {
        let (extra, used) = self.seen.get(&f.name).copied().unwrap_or_default();
        let pad = "            ";
        let mut lines = vec![format!(
            "{}Address {:#x}, {} bytes, {} instructions, cyclomatic complexity {}, recovery {}.",
            f.demangled.as_ref().map_or(String::new(), |d| format!("{d}. ")),
            f.address,
            f.size,
            f.instructions,
            f.cyclomatic_complexity,
            f.recovery
        )];
        let mut flags = Vec::new();
        if f.entry_point {
            flags.push("Entry point.");
        }
        if f.exported {
            flags.push("Exported.");
        }
        if f.never_returns {
            flags.push("Never returns.");
        }
        if !flags.is_empty() {
            lines.push(flags.join(" "));
        }
        if let Some(src) = &f.source {
            lines.push(format!("Source: {src}."));
        }
        if let Some(rec) = &f.recognized {
            lines.push(format!("Recognized pattern: {rec}."));
        }
        if let Some(d) = &f.declared {
            let v = |v: &Variable| c::declare(v);
            let ps: Vec<String> = d.parameters.iter().map(v).collect();
            lines.push(format!("Declared as: {}", c::declare(&Variable { name: format!("{}({})", d.name, ps.join(", ")), ty: d.returns.clone() })));
            if !d.inlined.is_empty() {
                lines.push(format!("Inlined: {}.", d.inlined.join(", ")));
            }
        }
        lines.extend(f.warnings.iter().map(|w| format!("Warning: {w}")));
        let name = self.names[&f.name].clone();
        let _ = writeln!(o, "        action def {name} {{");
        doc(o, pad, &lines);

        let mut local = Names::default();
        local.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        // Steps are named b1, c1, d1, m1 and s1; the decompiler never uses such names.
        for (p, n) in f.parameters.iter().zip(parameter_names(f)) {
            local.used.insert(n.trim_matches('\'').to_string());
            local.map.insert(p.name.clone(), n);
        }
        let known = parameter_names(f);
        for (p, n) in f.parameters.iter().zip(&known) {
            let t = self.ty(&p.ty);
            let _ = writeln!(o, "{pad}in {n} : {t};");
        }
        // Some call sites pass more than the function was found to use.
        for k in f.parameters.len()..extra {
            let t = self.ty("unknown");
            let aname = local.add(&format!("a{}", k + 1));
            let _ = writeln!(o, "{pad}in {aname} : {t} [0..1];");
        }
        if f.returns != "void" {
            let t = self.ty(&f.returns);
            let _ = writeln!(o, "{pad}out result : {t};");
        } else if used {
            let t = self.ty("unknown");
            let _ = writeln!(o, "{pad}out result : {t} {{ doc /* used by callers, although no value was found to be returned */ }}");
        }
        if !f.body.is_empty() {
            self.body(f, pre, local, pad, o);
        }
        let _ = writeln!(o, "        }}");
    }

    fn body(&mut self, f: &Function, pre: Option<LoweredBody>, mut local: Names, pad: &str, o: &mut String) {
        let (sizes, returns, fields) =
            (std::sync::Arc::clone(&self.sizes), std::sync::Arc::clone(&self.returns), std::sync::Arc::clone(&self.fields));
        let lowered = pre.unwrap_or_else(|| lower_body(f, (self.m.bits as u64 / 8).max(1), &sizes, &returns, &fields));
        let types = Types { vars: lowered.vars, pointer: (self.m.bits as u64 / 8).max(1), sizes: &sizes, returns: &returns, fields: Some(&fields) };
        for v in f.locals.iter().chain(&lowered.temps) {
            let n = local.add(&v.name);
            let shape = v.ty.find('[').filter(|_| lower::is_array(&v.ty));
            let t = self.ty(shape.map_or(&v.ty[..], |i| v.ty[..i].trim_end()));
            let count = shape.map_or(String::new(), |i| {
                let n: Option<u64> = v.ty[i..].split(['[', ']']).filter(|s| !s.is_empty()).map(|s| s.parse::<u64>().ok()).product();
                format!(" [{}] ordered nonunique", n.map_or("*".into(), |n| n.to_string()))
            });
            let _ = writeln!(o, "{pad}attribute {n} : {t}{count};");
        }
        let mut b = Body { e: self, types, names: local.map, used: local.used, calls: 0, stores: 0 };
        if let Some(g) = &lowered.graph {
            b.graph(g, &f.returns, pad, o);
        } else {
            let _ = writeln!(o, "{pad}first start;");
            b.structured(&lowered.nested, &f.returns, pad.len() / 4, "then ", o);
            let _ = writeln!(o, "{pad}then done;");
        }
    }
}

struct LoweredBody {
    vars: BTreeMap<String, String>,
    temps: Vec<Variable>,
    nested: Vec<Stmt>,
    graph: Option<lower::Graph>,
}

fn lower_body(
    f: &Function,
    pointer: u64,
    sizes: &BTreeMap<String, u64>,
    returns: &BTreeMap<String, String>,
    fields: &lower::FieldMap,
) -> LoweredBody {
    let vars = f.parameters.iter().chain(&f.locals).chain(&f.globals).map(|v| (v.name.clone(), v.ty.clone())).collect();
    let mut types = Types { vars, pointer, sizes, returns, fields: Some(fields) };
    let (temps, stmts) = lower::purify(&f.body, &mut types);
    let nested = lower::nest_returns(stmts.clone());
    let graph = if lower::is_structured(&nested, true) && lower::depth(&nested) <= 12 { None } else { Some(lower::graph(&stmts)) };
    LoweredBody { vars: types.vars, temps, nested, graph }
}

fn parameter_names(f: &Function) -> Vec<String> {
    let mut n = Names::default();
    n.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
    f.parameters.iter().map(|p| n.add(&p.name)).collect()
}

fn call_sites(m: &Model) -> BTreeMap<String, (usize, bool)> {
    let out = std::cell::RefCell::new(BTreeMap::<String, (usize, bool)>::new());
    for f in &m.functions {
        let on_expr = &mut |e: &Expr| {
            if let Expr::Call(c) = e {
                if let Target::Function(n) | Target::Import(n) = &c.target {
                    out.borrow_mut().entry(n.clone()).or_default().1 = true;
                }
            }
        };
        walk_ref(&f.body, on_expr, &mut |c| {
            if let Target::Function(n) | Target::Import(n) = &c.target {
                let mut out = out.borrow_mut();
                let k = &mut out.entry(n.clone()).or_default().0;
                *k = (*k).max(c.arguments.len());
            }
        });
    }
    out.into_inner()
}

fn section_part(s: &Section, name: &str, o: &mut String) {
    let _ = writeln!(
        o,
        "            part {name} : Section {{ :>> address = {}; :>> bytes = {}; :>> kind = {}; :>> writable = {}; :>> executable = {}; :>> entropy = {:.2}; }}",
        s.address,
        s.size,
        string(s.kind),
        s.writable,
        s.executable,
        s.entropy
    );
}

pub fn render(m: &Model) -> String {
    let mut e = Emitter::new(m);

    // The program comes first because writing it collects the types and primitives it needs.
    let mut program = String::new();
    for g in &m.globals {
        let shape = g.ty.find('[').filter(|_| lower::is_array(&g.ty));
        let t = e.ty(shape.map_or(&g.ty[..], |i| g.ty[..i].trim_end()));
        let (count, value) =
            if shape.is_some() { (" [*] ordered nonunique", None) } else { ("", g.initial.as_deref().and_then(|b| initial(b, &g.ty, m))) };
        let about = format!("at address {}", g.address)
            + &g.initial.as_ref().filter(|_| value.is_none()).map_or(String::new(), |b| format!(", initial bytes {b}"));
        let value = value.map_or(String::new(), |v| format!(" := {v}"));
        let _ = writeln!(program, "        attribute {} : {t}{count}{value} {{ doc /* {about} */ }}", e.names[&g.name]);
    }
    for t in &m.constants {
        let n = quote_free(&format!("table_{:x}", t.address), &e.names);
        let more = if t.bytes.len() as u64 / 2 < t.size { format!(", the first {} shown", t.bytes.len() / 2) } else { String::new() };
        let _ = writeln!(program, "        attribute {n} : String = \"{}\" {{ doc /* read-only bytes at address {}{more} */ }}", t.bytes, t.address);
    }
    for t in &m.strings {
        let n = quote_free(&format!("text_{:x}", t.address), &e.names);
        let _ = writeln!(program, "        attribute {n} : String = {} {{ doc /* at address {} */ }}", string(&t.value), t.address);
    }
    let libraries = e.libraries();
    for l in libraries.keys() {
        let _ = writeln!(program, "        port {} : ~{}::Services;", quote(&format!("uses {l}")), quote(l));
    }
    let exported: Vec<(&Export, String)> = m.exports.iter().filter_map(|x| Some((x, e.names.get(x.function.as_ref()?)?.clone()))).collect();
    if !exported.is_empty() {
        let _ = writeln!(program, "        port exports : Exports;");
    }
    let pointer = (m.bits as u64 / 8).max(1);
    let mut prelowered: Vec<Option<LoweredBody>> = if m.functions.len() >= 16 {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
        let n_threads = cores.min(m.functions.len() / 8).max(1);
        if n_threads > 1 {
            let chunk = m.functions.len().div_ceil(n_threads);
            let (sizes, returns, fields) = (&e.sizes, &e.returns, &e.fields);
            std::thread::scope(|s| {
                let handles: Vec<_> = m
                    .functions
                    .chunks(chunk)
                    .map(|slice| {
                        s.spawn(move || {
                            slice.iter().map(|f| (!f.body.is_empty()).then(|| lower_body(f, pointer, sizes, returns, fields))).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let mut all = Vec::with_capacity(m.functions.len());
                for h in handles {
                    all.extend(h.join().expect("sysml lower worker"));
                }
                all
            })
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    for (idx, f) in m.functions.iter().enumerate() {
        let _ = writeln!(program);
        let pre = prelowered.get_mut(idx).and_then(Option::take);
        e.function(f, pre, &mut program);
    }
    // Functions that were left out, or that are not in this file.
    let described: BTreeSet<&str> = m.functions.iter().map(|f| f.name.as_str()).chain(m.imports.iter().map(|i| i.name.as_str())).collect();
    for (n, (arguments, _)) in e.seen.clone().iter().filter(|s| !described.contains(s.0.as_str())) {
        let a = Action {
            parameters: (1..=*arguments).map(|k| (format!("a{k}"), "unknown".into())).collect(),
            optional_from: 0,
            returns: Some("unknown".into()),
            doc: vec!["Called, but not analysed.".into()],
        };
        let name = e.names[n].clone();
        let _ = writeln!(program);
        e.action(&name, &a, "        ", &mut program);
    }
    let mut calls = String::new();
    for f in &m.functions {
        let mut to: Vec<String> = f.calls.iter().filter_map(|n| e.names.get(n).cloned()).collect();
        to.extend(f.uses.iter().filter_map(|n| e.imports.get(n).cloned()));
        if !to.is_empty() {
            let _ = writeln!(calls, "        dependency from {} to {};", e.names[&f.name], to.join(", "));
        }
    }

    let mut packages = String::new();
    for (l, list) in &libraries {
        let _ = writeln!(packages, "    package {} {{", quote(l));
        let _ = writeln!(packages, "        private import Types::*;");
        for i in list {
            if i.kind == "data" {
                let mut d = Vec::new();
                d.extend(i.demangled.clone());
                d.push("Imported data symbol.".into());
                let t = e.ty("unknown");
                let _ = writeln!(packages, "        attribute def {} :> {t} {{", quote(&i.name));
                doc(&mut packages, "            ", &d);
                let _ = writeln!(packages, "        }}");
            } else {
                let a = e.import_action(i);
                e.action(&quote(&i.name), &a, "        ", &mut packages);
            }
        }
        let _ = writeln!(packages, "        port def Services {{");
        for i in list {
            if i.kind == "data" {
                let _ = writeln!(packages, "            attribute {} : {}::{};", quote(&format!("data {}", i.name)), quote(l), quote(&i.name));
            } else {
                let _ = writeln!(packages, "            ref action {} : {}::{};", quote(&format!("call {}", i.name)), quote(l), quote(&i.name));
            }
        }
        let _ = writeln!(packages, "        }}\n        part def Library {{ port services : Services; }}\n    }}");
    }

    let mut o = String::new();
    let _ = writeln!(o, "package {} {{", quote(&format!("binspec {}", &m.sha256[..m.sha256.len().min(12)])));
    let mut head = vec![m.title(), format!("SHA-256 {}, {} bytes. Generated by {}.", m.sha256, m.size, m.generator)];
    head.extend(m.diagnostics.iter().map(|d| format!("Note: {d}.")));
    doc(&mut o, "    ", &head);
    let _ = writeln!(o, "    private import ScalarValues::*;\n");
    if !m.functions.is_empty() {
        o += MACHINE;
        let _ = writeln!(o, "    }}\n");
    }
    if !e.primitives.is_empty() || e.pointer_calls.is_some() {
        let _ = writeln!(o, "    package Processor {{\n        doc /* Operations the C language cannot express, named as Ghidra names them. */");
        for (n, args) in &e.primitives {
            let ps: String = (1..=*args).map(|i| format!("in a{i} : ScalarValue [0..1]; ")).collect();
            let base = n.trim_end_matches(|c: char| c.is_ascii_digit());
            let about = match base {
                "CONCAT" => "doc /* joins the bytes of two values; the digits are their sizes, high part first */ ",
                "SUB" => "doc /* cuts bytes out of a value: sizes of input and output, second argument is the lowest byte */ ",
                "CARRY" => "doc /* unsigned addition overflows */ ",
                "SCARRY" => "doc /* signed addition overflows */ ",
                "SBORROW" => "doc /* signed subtraction overflows */ ",
                "POPCOUNT" => "doc /* number of one bits */ ",
                "LZCOUNT" => "doc /* number of leading zero bits */ ",
                _ => "",
            };
            if lower::is_pure(n) {
                let ret = match base {
                    "CARRY" | "SCARRY" | "SBORROW" | "NAN" => "Boolean",
                    "ABS" | "SQRT" | "CEIL" | "FLOOR" | "ROUND" | "INT2FLOAT" | "FLOAT2FLOAT" => "Real",
                    _ => "Integer",
                };
                let _ = writeln!(o, "        calc def {} {{ {about}{ps}return : {ret}; }}", quote(n));
            } else {
                let _ = writeln!(o, "        action def {} {{ {about}{ps}out result : Integer; }}", quote(n));
            }
        }
        if let Some(n) = e.pointer_calls {
            let ps: String = (1..=n).map(|i| format!("in a{i} : ScalarValue [0..1]; ")).collect();
            let _ = writeln!(o, "        action def CallThroughPointer {{ in target : Integer; {ps}out result : Integer; }}");
        }
        let _ = writeln!(o, "    }}\n");
    }

    // Structures refer to further types.
    for t in &m.types {
        for f in &t.fields {
            let shape = f.ty.find('[').filter(|_| lower::is_array(&f.ty));
            e.types.insert(shape.map_or(&f.ty[..], |i| f.ty[..i].trim_end()).to_string());
        }
    }
    let defined: BTreeSet<&str> = m.types.iter().map(|t| t.name.as_str()).collect();
    if !e.types.is_empty() || !m.types.is_empty() {
        let _ = writeln!(o, "    package Types {{");
        let sizes = e.sizes.clone();
        let none = BTreeMap::new();
        let types = Types { vars: BTreeMap::new(), pointer: (m.bits as u64 / 8).max(1), sizes: &sizes, returns: &none, fields: None };
        for t in e.types.iter().filter(|t| !defined.contains(t.as_str())) {
            let (base, about) = match types.kind(t) {
                _ if t == "unknown" => ("ScalarValue", "a value whose type was not determined".to_string()),
                _ if t.is_empty() => continue,
                Kind::Bool => ("Boolean", "one byte".into()),
                Kind::Real => ("Real", format!("IEEE 754, {} bytes", types.size(t).unwrap_or(0))),
                Kind::Pointer => ("Integer", format!("address, {} bytes", types.pointer)),
                k => match types.size(t) {
                    _ if t == "code" => ("Integer", "machine code".into()),
                    _ if t == "void" => ("Integer", "no particular type".into()),
                    Some(n) if t.starts_with("undefined") => ("Integer", format!("{n} bytes of undetermined meaning")),
                    Some(n) => ("Integer", format!("{}, {} bits", if k == Kind::Signed { "signed" } else { "unsigned" }, n * 8)),
                    None => ("ScalarValue", "size unknown".into()),
                },
            };
            let _ = writeln!(o, "        attribute def {} :> {base} {{ doc /* {about} */ }}", quote(t));
        }
        // Different scopes may use the same name; references mean the first one.
        let mut type_names = Names::default();
        for t in &m.types {
            let type_name = type_names.add(&t.name);
            if t.kind == "enum" {
                let mut n = Names::default();
                let _ = writeln!(o, "        enum def {type_name} :> Integer {{");
                for (name, v) in &t.values {
                    let _ = writeln!(o, "            {} = {v};", n.add(name));
                }
                let _ = writeln!(o, "        }}");
                continue;
            }
            let _ = writeln!(o, "        attribute def {type_name} {{\n            doc /* {}, {} bytes */", t.kind, t.size);
            let mut n = Names::default();
            n.used.extend(["self", "that"].map(String::from));
            for f in &t.fields {
                let shape = f.ty.find('[').filter(|_| lower::is_array(&f.ty));
                let ty = quote(shape.map_or(&f.ty[..], |i| f.ty[..i].trim_end()));
                let count = if shape.is_some() { " [*] ordered nonunique" } else { "" };
                let _ = writeln!(
                    o,
                    "            attribute {} : Types::{ty}{count} {{ doc /* {} at offset {} */ }}",
                    n.add(&f.name),
                    comment(&f.ty),
                    f.offset
                );
            }
            let _ = writeln!(o, "        }}");
        }
        let _ = writeln!(o, "    }}\n");
    }
    o += &packages;
    if !packages.is_empty() {
        let _ = writeln!(o);
    }

    if let Some(d) = &m.data {
        blob(m, d, &mut o);
    } else if !m.members.is_empty() || m.kind == "archive" {
        let _ = writeln!(o, "    part def Member {{ attribute bytes : Integer; }}\n    part archive {{");
        let mut n = Names::default();
        n.used.extend(["self", "that"].map(String::from));
        for x in &m.members {
            let _ = writeln!(o, "        part {} : Member {{ :>> bytes = {}; }}", n.add(&x.name), x.size);
        }
        let _ = writeln!(o, "    }}");
    } else {
        let _ = writeln!(o, "    part def Section {{");
        let _ = writeln!(o, "        attribute address : Integer;\n        attribute bytes : Integer;\n        attribute kind : String;");
        let _ = writeln!(o, "        attribute writable : Boolean;\n        attribute executable : Boolean;");
        let _ = writeln!(o, "        attribute entropy : Real {{ doc /* bits per byte */ }}\n    }}\n");
        if !exported.is_empty() {
            let _ = writeln!(o, "    port def Exports {{");
            let mut n = Names::default();
            for (x, f) in &exported {
                let _ = writeln!(o, "        ref action {} : Program::{f};", n.add(&format!("call {}", x.name)));
            }
            let _ = writeln!(o, "    }}\n");
        }
        let _ = writeln!(o, "    part def Program {{");
        if !m.functions.is_empty() {
            let _ = writeln!(o, "        private import Machine::*;");
        }
        if !e.types.is_empty() || !m.types.is_empty() {
            let _ = writeln!(o, "        private import Types::*;");
        }
        for (k, v) in [
            ("format", &m.format),
            ("kind", &m.kind),
            ("operatingSystem", &m.os),
            ("architecture", &m.architecture),
            ("byteOrder", &m.endianness.to_string()),
        ] {
            let _ = writeln!(o, "        attribute {} : String = {};", quote_free(k, &e.names), string(v));
        }
        let _ = writeln!(o, "        attribute {} : Integer = {};", quote_free("addressBits", &e.names), m.bits);
        o += &program;
        if !m.vtables.is_empty() {
            let mut vnames = Names::default();
            vnames.used.extend(TAKEN.iter().map(|s| s.to_string()));
            vnames.used.extend(e.names.values().map(|s| s.trim_matches('\'').to_string()));
            let _ = writeln!(o, "\n        // Virtual method tables");
            for vt in &m.vtables {
                let vname = vnames.add(&format!("vtable {}", vt.class));
                let _ = writeln!(o, "        part {vname} {{");
                let mut vdoc = vec![format!("C++ virtual method table for {} at {:#x}.", vt.class, vt.address)];
                if !vt.bases.is_empty() {
                    vdoc.push(format!("Inherits from: {}.", vt.bases.join(", ")));
                }
                doc(&mut o, "            ", &vdoc);
                for (slot, meth) in vt.methods.iter().enumerate() {
                    if let Some(target) = e.names.get(meth) {
                        let _ = writeln!(o, "            ref action {} : {target};", quote(&format!("slot {slot}")));
                    }
                }
                let _ = writeln!(o, "        }}");
            }
        }
        if !calls.is_empty() {
            let _ = writeln!(o, "\n        // Call graph\n{}", calls.trim_end());
        }
        let _ = writeln!(o, "    }}\n");
        let _ = writeln!(o, "    part def System {{\n        part program : Program {{");
        let mut n = Names::default();
        n.used.extend(TAKEN.iter().map(|s| s.to_string()));
        n.used.extend(["program", "format", "kind", "operatingSystem", "architecture", "byteOrder", "addressBits", "exports"].map(String::from));
        for s in &m.sections {
            // A section must not redefine a feature of the program by accident.
            let name = if e.names.contains_key(&s.name) { format!("section {}", s.name) } else { s.name.clone() };
            section_part(s, &n.add(&name), &mut o);
        }
        let _ = writeln!(o, "        }}");
        for l in m.libraries.iter().filter(|l| !libraries.contains_key(*l)) {
            let _ = writeln!(o, "        part {} {{ doc /* loaded with the program */ }}", quote(&format!("library {l}")));
        }
        for l in libraries.keys() {
            let part = quote(&format!("library {l}"));
            let _ = writeln!(o, "        part {part} : {}::Library;", quote(l));
            let _ = writeln!(o, "        connect program.{} to {part}.services;", quote(&format!("uses {l}")));
        }
        let _ = writeln!(o, "    }}");
    }
    if let Some(ui) = &m.ui {
        emit_sysml_ui(ui, &mut o);
    }
    if let Some(surf) = &m.surfaces {
        emit_sysml_surfaces(surf, &mut o);
    }
    if let Some(proto) = &m.protocols {
        emit_sysml_protocols(proto, &mut o);
    }
    o + "}\n"
}

fn emit_sysml_widget(w: &UiWidget, names: &mut Names, pad: &str, o: &mut String, depth: usize) {
    if depth > 64 {
        return;
    }
    let wname = names.add(&format!("w_{}", w.id));
    let _ = writeln!(o, "{pad}part {wname} {{");
    let inner = format!("{pad}    ");
    if let Some(b) = &w.bounds {
        doc(o, &inner, &[format!("Bounds: ({}, {}) {}x{} {}.", b.x, b.y, b.width, b.height, b.units)]);
    }
    let _ = writeln!(o, "{inner}attribute role : String = {};", string(&w.role));
    if let Some(lbl) = &w.label {
        let _ = writeln!(o, "{inner}attribute label : String = {};", string(lbl));
    }
    if let Some(rid) = &w.resource_id {
        let _ = writeln!(o, "{inner}attribute resourceId : String = {};", string(rid));
    }
    if let Some(class) = &w.framework_class {
        let _ = writeln!(o, "{inner}attribute frameworkClass : String = {};", string(class));
    }
    let lines: Vec<String> = w.properties.iter().map(|(k, v)| format!("{k} = {v}")).collect();
    if !lines.is_empty() {
        let _ = writeln!(o, "{inner}attribute properties : String = {};", string(&lines.join("; ")));
    }
    for ev in &w.events {
        if let Some(h) = &ev.handler {
            doc(o, &inner, &[format!("Event {} -> {}.", ev.trigger, h)]);
        }
    }
    if !w.children.is_empty() {
        let mut child_names = Names::default();
        child_names.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        child_names.used.extend(["role", "label", "resourceId", "frameworkClass", "properties"].map(String::from));
        for ch in &w.children {
            emit_sysml_widget(ch, &mut child_names, &inner, o, depth + 1);
        }
    }
    let _ = writeln!(o, "{pad}}}");
}

fn emit_sysml_menu_items(items: &[UiMenuItem], names: &mut Names, pad: &str, o: &mut String) {
    for it in items.iter().filter(|i| !i.separator) {
        let name = names.add(&format!("item_{}", it.command_id.as_deref().and_then(|c| c.rsplit('.').next()).unwrap_or(&it.label)));
        let inner = format!("{pad}    ");
        let _ = writeln!(o, "{pad}part {name} {{");
        if let Some(h) = &it.handler {
            doc(o, &inner, &[format!("Event click -> {h}.")]);
        }
        let _ = writeln!(o, "{inner}attribute label : String = {};", string(&it.label));
        if let Some(k) = &it.shortcut {
            let _ = writeln!(o, "{inner}attribute shortcut : String = {};", string(k));
        }
        let mut below = Names::default();
        below.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        below.used.extend(["label", "shortcut"].map(String::from));
        emit_sysml_menu_items(&it.children, &mut below, &inner, o);
        let _ = writeln!(o, "{pad}}}");
    }
}

fn emit_sysml_ui(ui: &UiModel, o: &mut String) {
    let _ = writeln!(o, "\n    part def UserInterface {{");
    doc(
        o,
        "        ",
        &[format!(
            "Extracted {} UI/UX model ({}). Views: {}, menus: {}, shortcuts: {}, events: {}.",
            ui.kind,
            ui.frameworks.join(", "),
            ui.views.len(),
            ui.menus.len(),
            ui.shortcuts.len(),
            ui.events.len()
        )],
    );
    let _ = writeln!(o, "        attribute uiKind : String = {};", string(&ui.kind));
    if !ui.observability.is_empty() {
        let _ = writeln!(o, "        attribute observability : String = {};", string(&ui.observability));
    }
    if !ui.frameworks.is_empty() {
        let _ = writeln!(o, "        attribute frameworks : String = {};", string(&ui.frameworks.join(", ")));
    }
    let mut top_names = Names::default();
    top_names.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
    top_names.used.extend(["uiKind", "observability", "frameworks"].map(String::from));
    for v in &ui.views {
        let vname = top_names.add(&format!("view_{}", v.id));
        let _ = writeln!(o, "        part {vname} {{");
        let mut vdoc = vec![format!("{} '{}' (source: {}).", v.kind, v.name, v.source)];
        if let Some(bf) = &v.builder_function {
            vdoc.push(format!("Builder function: {bf}."));
        }
        for ev in &v.events {
            if let Some(h) = &ev.handler {
                vdoc.push(format!("Event {} -> {h}.", ev.trigger));
            }
        }
        if let Some(b) = v.bounds.as_ref().filter(|_| v.source == "delphi_dfm") {
            vdoc.push(format!("Size: {}x{} {}.", b.width, b.height, b.units));
        }
        doc(o, "            ", &vdoc);
        let _ = writeln!(o, "            attribute viewKind : String = {};", string(&v.kind));
        if let Some(t) = &v.title {
            let _ = writeln!(o, "            attribute title : String = {};", string(t));
        }
        let mut wnames = Names::default();
        wnames.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        wnames.used.extend(["viewKind", "title"].map(String::from));
        for w in &v.widgets {
            emit_sysml_widget(w, &mut wnames, "            ", o, 0);
        }
        let _ = writeln!(o, "        }}");
    }
    for menu in &ui.menus {
        let mname = top_names.add(&format!("menu_{}", menu.id));
        let labels: Vec<String> = menu.items.iter().filter(|i| !i.separator).map(|i| i.label.clone()).collect();
        let _ = writeln!(o, "        part {mname} {{");
        doc(o, "            ", &[format!("Menu '{}' ({}): {}.", menu.name, menu.source, labels.join(", "))]);
        let mut inames = Names::default();
        inames.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        emit_sysml_menu_items(&menu.items, &mut inames, "            ", o);
        let _ = writeln!(o, "        }}");
    }
    if !ui.shortcuts.is_empty() {
        let sc_part = top_names.add("shortcuts");
        let lines: Vec<String> = ui
            .shortcuts
            .iter()
            .take(32)
            .map(|s| format!("{} -> {}", s.keys, s.handler.as_deref().or(s.action.as_deref()).unwrap_or("command")))
            .collect();
        let _ = writeln!(o, "        part {sc_part} {{");
        doc(o, "            ", &[format!("Keyboard shortcuts: {}.", lines.join("; "))]);
        let _ = writeln!(o, "        }}");
    }
    let _ = writeln!(o, "    }}");

    if !ui.transitions.is_empty() {
        let mut snames = Names::default();
        snames.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        let mut state_ids: BTreeMap<String, String> = BTreeMap::new();
        for tr in &ui.transitions {
            for end in [&tr.from_view, &tr.to_view] {
                if !state_ids.contains_key(end) {
                    state_ids.insert(end.clone(), snames.add(&format!("s_{end}")));
                }
            }
        }
        let _ = writeln!(o, "\n    state def UXFlow {{");
        for sid in state_ids.values() {
            let _ = writeln!(o, "        state {sid};");
        }
        for (i, tr) in ui.transitions.iter().enumerate() {
            let from = &state_ids[&tr.from_view];
            let to = &state_ids[&tr.to_view];
            let tname = snames.add(&format!("t_{}", i + 1));
            let _ = writeln!(o, "        transition {tname} first {from} then {to};");
        }
        let _ = writeln!(o, "    }}");
    }
}

fn emit_sysml_surfaces(s: &AppSurfaces, o: &mut String) {
    let _ = writeln!(o, "\n    part def ApplicationSurfaces {{");
    let mut sdoc = vec![format!("Fabric: {}, UI observability: {}.", s.fabric, s.ui_observability)];
    for r in &s.ui_observability_reasons {
        sdoc.push(r.clone());
    }
    doc(o, "        ", &sdoc);
    let _ = writeln!(o, "        attribute fabric : String = {};", string(&s.fabric));
    let _ = writeln!(o, "        attribute uiObservability : String = {};", string(&s.ui_observability));
    if let Some(sub) = &s.pe_subsystem {
        let _ = writeln!(o, "        attribute peSubsystem : String = {};", string(sub));
    }
    if let Some(am) = &s.app_model {
        let _ = writeln!(o, "        attribute appModel : String = {};", string(am));
    }
    let mut names = Names::default();
    names.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
    names.used.extend(["fabric", "uiObservability", "peSubsystem", "appModel"].map(String::from));

    if let Some(cli) = &s.cli {
        let cname = names.add("cliSurface");
        let _ = writeln!(o, "        part {cname} {{");
        if !cli.notable_flags.is_empty() {
            let _ = writeln!(o, "            attribute notableFlags : String = {};", string(&cli.notable_flags.join(", ")));
        }
        if !cli.flags.is_empty() {
            let _ =
                writeln!(o, "            attribute flags : String = {};", string(&cli.flags.iter().take(48).cloned().collect::<Vec<_>>().join(", ")));
        }
        if !cli.execution_aliases.is_empty() {
            let _ = writeln!(o, "            attribute executionAliases : String = {};", string(&cli.execution_aliases.join(", ")));
        }
        let _ = writeln!(o, "        }}");
    }
    for eng in &s.scripting_engines {
        let ename = names.add(&format!("scripting_{}", eng.language));
        let _ = writeln!(o, "        part {ename} {{");
        let _ = writeln!(o, "            attribute language : String = {};", string(&eng.language));
        if !eng.evidence.is_empty() {
            let _ = writeln!(o, "            attribute evidence : String = {};", string(&eng.evidence.join(", ")));
        }
        let _ = writeln!(o, "        }}");
    }
    if !s.plugin_loaders.is_empty() {
        let pname = names.add("pluginSystem");
        let _ = writeln!(o, "        part {pname} {{");
        let _ = writeln!(o, "            attribute loaders : String = {};", string(&s.plugin_loaders.join(", ")));
        if !s.plugin_paths.is_empty() {
            let _ = writeln!(o, "            attribute paths : String = {};", string(&s.plugin_paths.join(", ")));
        }
        let _ = writeln!(o, "        }}");
    }
    for (i, ipc) in s.ipc_protocols.iter().enumerate() {
        let iname = names.add(&format!("ipc_{}_{}", ipc.protocol, i + 1));
        let _ = writeln!(o, "        part {iname} {{");
        let _ = writeln!(o, "            attribute protocol : String = {};", string(&ipc.protocol));
        let _ = writeln!(o, "            attribute evidence : String = {};", string(&ipc.evidence));
        let _ = writeln!(o, "        }}");
    }
    for (i, ep) in s.network_endpoints.iter().take(32).enumerate() {
        let nname = names.add(&format!("endpoint_{}", i + 1));
        let _ = writeln!(o, "        part {nname} {{");
        let _ = writeln!(o, "            attribute method : String = {};", string(&ep.method));
        if let Some(h) = &ep.host {
            let _ = writeln!(o, "            attribute host : String = {};", string(h));
        }
        let _ = writeln!(o, "            attribute endpointPath : String = {};", string(&ep.path));
        let _ = writeln!(o, "            attribute source : String = {};", string(&ep.source));
        let _ = writeln!(o, "        }}");
    }
    let _ = writeln!(o, "    }}");
}

fn emit_sysml_protocols(p: &ProtocolArtifacts, o: &mut String) {
    let _ = writeln!(o, "\n    part def ProtocolArtifacts {{");
    let mut names = Names::default();
    names.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
    for (i, c) in p.crypto.iter().enumerate() {
        let cname = names.add(&format!("crypto_{}", i + 1));
        let _ = writeln!(o, "        part {cname} {{");
        let _ = writeln!(o, "            attribute algorithm : String = {};", string(&c.algorithm));
        let _ = writeln!(o, "            attribute kind : String = {};", string(&c.kind));
        let _ = writeln!(o, "            attribute evidence : String = {};", string(&c.evidence));
        let _ = writeln!(o, "            attribute offset : Integer = {};", c.offset);
        let _ = writeln!(o, "        }}");
    }
    for (i, cert) in p.certificates.iter().enumerate() {
        let cname = names.add(&format!("cert_{}", i + 1));
        let _ = writeln!(o, "        part {cname} {{");
        let _ = writeln!(o, "            attribute kind : String = {};", string(&cert.kind));
        let _ = writeln!(o, "            attribute offset : Integer = {};", cert.offset);
        let _ = writeln!(o, "            attribute bytes : Integer = {};", cert.bytes);
        let _ = writeln!(o, "        }}");
    }
    for (i, pb) in p.protobufs.iter().enumerate() {
        let pname = names.add(&format!("proto_{}", i + 1));
        let _ = writeln!(o, "        part {pname} {{");
        let _ = writeln!(o, "            attribute file : String = {};", string(&pb.file));
        if let Some(pkg) = &pb.package {
            let _ = writeln!(o, "            attribute protoPackage : String = {};", string(pkg));
        }
        let mut mnames = Names::default();
        mnames.used.extend(TAKEN.iter().copied().chain(LIBRARY.split_whitespace()).map(String::from));
        mnames.used.extend(["file", "protoPackage"].map(String::from));
        for msg in &pb.messages {
            let mn = mnames.add(&format!("msg_{}", msg.name));
            let fdesc: Vec<String> = msg.fields.iter().map(|f| format!("{} {} = {}", f.ty, f.name, f.number)).collect();
            let _ = writeln!(o, "            part {mn} {{");
            doc(o, "                ", &[format!("Protobuf message {}: {}.", msg.name, fdesc.join("; "))]);
            let _ = writeln!(o, "            }}");
        }
        let _ = writeln!(o, "        }}");
    }
    let _ = writeln!(o, "    }}");
}
fn initial(bytes: &str, ty: &str, m: &Model) -> Option<String> {
    let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
    let types = Types { vars: BTreeMap::new(), pointer: (m.bits as u64 / 8).max(1), sizes: &sizes, returns: &returns, fields: None };
    let mut b: Vec<u8> = (0..bytes.len() / 2).filter_map(|i| u8::from_str_radix(&bytes[2 * i..2 * i + 2], 16).ok()).collect();
    if types.size(ty) != Some(b.len() as u64) || b.len() > 16 {
        return None;
    }
    if m.endianness == "little" {
        b.reverse();
    }
    let v = b.iter().fold(0u128, |v, x| v << 8 | *x as u128);
    Some(match types.kind(ty) {
        Kind::Bool => (v != 0).to_string(),
        Kind::Real => {
            let r = match b.len() {
                4 => f32::from_bits(v as u32) as f64,
                8 => f64::from_bits(v as u64),
                _ => return None,
            };
            Some(format!("{r:?}")).filter(|_| r.is_finite())?
        }
        Kind::Signed if b.len() == 16 && v >> 127 != 0 => (v as i128).to_string(),
        Kind::Signed if b.len() < 16 && v >> (b.len() * 8 - 1) != 0 => (v as i128 - (1i128 << (b.len() * 8))).to_string(),
        _ => v.to_string(),
    })
}

/// Attribute name of the program that does not collide with a function or variable.
fn quote_free(name: &str, taken: &BTreeMap<String, String>) -> String {
    let mut n = name.to_string();
    while taken.contains_key(&n) {
        n.push('_');
    }
    quote(&n)
}

fn blob(m: &Model, d: &BlobProfile, o: &mut String) {
    let _ = writeln!(o, "    part def Region {{\n        attribute offset : Integer;\n        attribute bytes : Integer;");
    let _ = writeln!(o, "        attribute entropy : Real {{ doc /* bits per byte */ }}\n        attribute content : String;\n    }}");
    let _ = writeln!(o, "    part def Embedded {{ attribute offset : Integer; attribute format : String; }}");
    let _ = writeln!(o, "    attribute def Text {{ attribute offset : Integer; attribute value : String; }}\n");
    let _ = writeln!(o, "    part file {{\n        attribute bytes : Integer = {};\n        attribute entropy : Real = {:.2};", m.size, d.entropy);
    for (i, r) in d.regions.iter().enumerate() {
        let _ = writeln!(
            o,
            "        part region{} : Region {{ :>> offset = {}; :>> bytes = {}; :>> entropy = {:.2}; :>> content = {}; }}",
            i + 1,
            r.offset,
            r.size,
            r.entropy,
            string(&r.class)
        );
    }
    for (i, s) in d.signatures.iter().enumerate() {
        let _ = writeln!(o, "        part embedded{} : Embedded {{ :>> offset = {}; :>> format = {}; }}", i + 1, s.offset, string(&s.format));
    }
    for (i, s) in d.strings.iter().enumerate() {
        let _ = writeln!(o, "        attribute text{} : Text {{ :>> offset = {}; :>> value = {}; }}", i + 1, s.address, string(&s.value));
    }
    let _ = writeln!(o, "    }}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_quoted_when_needed() {
        assert_eq!(quote("crc32"), "crc32");
        assert_eq!(quote("exit"), "'exit'");
        assert_eq!(quote("std::a'b\\"), "'std::a\\'b\\\\'");
        assert_eq!(quote("1st"), "'1st'");
    }

    fn body(ty: &str, code: &str) -> String {
        let l = crate::clift::lift(&format!("void f({ty})\n{{\n{code}\n}}\n")).unwrap();
        let (sizes, returns) = (BTreeMap::new(), BTreeMap::new());
        let m: Model = crate::analyze::empty_model();
        let mut e = Emitter::new(&m);
        let vars = l.parameters.iter().map(|v| (v.name.clone(), v.ty.clone())).collect();
        let types = Types { vars, pointer: 8, sizes: &sizes, returns: &returns, fields: None };
        let mut b = Body { e: &mut e, types, names: BTreeMap::new(), used: BTreeSet::new(), calls: 0, stores: 0 };
        let mut o = String::new();
        b.structured(&l.body, "int32_t", 0, "", &mut o);
        o
    }

    #[test]
    fn pointer_arithmetic_is_in_bytes() {
        assert_eq!(body("int8 *p, int8 x", "x = p[2];"), "assign x := toSigned(load(p + 16, 8), 64);\n");
        assert_eq!(body("uint4 *p, uint4 i, uint4 x", "x = *(p + i);"), "assign x := load(p + (i * 4), 4);\n");
        assert_eq!(body("uint1 *p", "p = p + 1;"), "assign p := p + 1;\n");
        assert_eq!(body("int4 *p, int4 *q, int8 n", "n = q - p;"), "assign n := quotient(q - p, 4);\n");
    }

    #[test]
    fn truth_values_and_numbers_are_kept_apart() {
        assert_eq!(body("int4 a, int4 b", "a = (int4)(b < 3);"), "assign a := if (b < 3) ? 1 else 0;\n");
        assert_eq!(body("int4 a, bool b", "b = a && !b;"), "assign b := (a != 0) and (not b);\n");
        assert_eq!(body("uint4 a, int4 b", "a = (uint4)b >> 4 & 0xf;"), "assign a := bitAnd(shiftRight(toUnsigned(b, 32), 4), 15);\n");
    }

    #[test]
    fn unsigned_wrap_around_is_explicit() {
        assert_eq!(body("uint4 a, bool b", "b = a - 1 < 6;"), "assign b := toUnsigned(a - 1, 32) < 6;\n");
        assert_eq!(body("uint4 a, uint8 b", "b = (uint8)(a * 3);"), "assign b := toUnsigned(a * 3, 32);\n");
        assert_eq!(body("uint4 a", "a = ~a & 0xff;"), "assign a := bitAnd(bitNot(a), 255);\n");
        assert_eq!(body("int4 a, bool b", "b = a - 1 < 6;"), "assign b := (a - 1) < 6;\n");
        assert_eq!(body("uint1 a, bool b", "b = a - 1 < 6;"), "assign b := (a - 1) < 6;\n");
    }

    #[test]
    fn deep_expressions_take_linear_time() {
        let sum = vec!["(a * 3 < b)"; 60].join(" + ");
        assert!(body("uint4 a, uint4 b", &format!("a = {sum};")).len() < 10_000);
        let nested = (0..60).fold("a".to_string(), |e, _| format!("(uint4)((uint8)({e} + 1) >> 1)"));
        assert!(body("uint4 a", &format!("a = {nested};")).len() < 10_000);
    }

    #[test]
    fn memory_writes_state_their_width() {
        assert_eq!(body("int8 p", "*(uint2 *)(p + 6) = 7;"), "action s1 : Store { in address = p + 6; in bytes = 2; in value = 7; }\n");
    }

    #[test]
    fn mixed_signed_unsigned_and_widening_are_exact() {
        assert_eq!(body("int4 a, uint4 u, bool b", "b = a < u;"), "assign b := toUnsigned(a, 32) < u;\n");
        assert_eq!(body("int4 a, uint4 u, uint4 q", "q = a / u;"), "assign q := quotient(toUnsigned(a, 32), u);\n");
        assert_eq!(body("int8 a, uint4 u, bool b", "b = a < u;"), "assign b := a < u;\n");
        assert_eq!(body("uint4 a, uint4 b, uint8 w", "w = a - b;"), "assign w := toUnsigned(a - b, 32);\n");
    }

    #[test]
    fn default_only_switch_runs_its_body() {
        let out = body("int4 x, int4 y", "switch (x) { default: y = 1; }");
        assert_eq!(out, "assign y := 1;\n");
    }

    #[test]
    fn step_names_avoid_dwarf_variable_collisions() {
        let mut m = crate::analyze::empty_model();
        let l = crate::clift::lift("void f(int4 c1, int8 s1)\n{\n *(int4 *)s1 = 1;\n g(c1);\n}\n").unwrap();
        m.functions.push(Function {
            name: "f".into(),
            demangled: None,
            source: None,
            recognized: None,
            address: 0x1000,
            size: 16,
            instructions: 4,
            cyclomatic_complexity: 1,
            found_by: "debug_info",
            entry_point: false,
            exported: false,
            never_returns: false,
            recovery: "complete",
            warnings: Vec::new(),
            returns: l.returns,
            parameters: l.parameters,
            declared: None,
            locals: l.locals,
            globals: Vec::new(),
            calls: Vec::new(),
            uses: Vec::new(),
            calls_through_pointers: false,
            strings: Vec::new(),
            body: l.body,
        });
        let out = render(&m);
        assert!(out.contains("in c1 : int32_t;"));
        assert!(out.contains("in s1 : int64_t;"));
        assert!(out.contains("action s1_ : Store"), "{out}");
        assert!(out.contains("action c1_ : "), "{out}");
    }
}
