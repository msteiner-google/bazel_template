use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uint};

#[repr(C)]
struct Z3ConfigOpaque {
    _private: [u8; 0],
}

#[repr(C)]
struct Z3ContextOpaque {
    _private: [u8; 0],
}

#[repr(C)]
struct Z3SolverOpaque {
    _private: [u8; 0],
}

#[repr(C)]
struct Z3ModelOpaque {
    _private: [u8; 0],
}

type Z3Config = *mut Z3ConfigOpaque;
type Z3Context = *mut Z3ContextOpaque;
type Z3Solver = *mut Z3SolverOpaque;
type Z3Model = *mut Z3ModelOpaque;
type Z3ErrorHandler = extern "C" fn(Z3Context, c_uint);

const Z3_L_FALSE: c_int = -1;
const Z3_L_TRUE: c_int = 1;

unsafe extern "C" {
    fn Z3_get_version(
        major: *mut c_uint,
        minor: *mut c_uint,
        build_number: *mut c_uint,
        revision_number: *mut c_uint,
    );
    fn Z3_mk_config() -> Z3Config;
    fn Z3_del_config(c: Z3Config);
    fn Z3_set_param_value(c: Z3Config, param_id: *const c_char, param_value: *const c_char);
    fn Z3_mk_context(c: Z3Config) -> Z3Context;
    fn Z3_del_context(c: Z3Context);
    fn Z3_set_error_handler(c: Z3Context, h: Option<Z3ErrorHandler>);
    fn Z3_get_error_code(c: Z3Context) -> c_uint;
    fn Z3_get_error_msg(c: Z3Context, err: c_uint) -> *const c_char;
    fn Z3_mk_solver(c: Z3Context) -> Z3Solver;
    fn Z3_solver_inc_ref(c: Z3Context, s: Z3Solver);
    fn Z3_solver_dec_ref(c: Z3Context, s: Z3Solver);
    fn Z3_solver_from_string(c: Z3Context, s: Z3Solver, s_str: *const c_char);
    fn Z3_solver_check(c: Z3Context, s: Z3Solver) -> c_int;
    fn Z3_solver_get_model(c: Z3Context, s: Z3Solver) -> Z3Model;
    fn Z3_model_inc_ref(c: Z3Context, m: Z3Model);
    fn Z3_model_dec_ref(c: Z3Context, m: Z3Model);
    fn Z3_model_to_string(c: Z3Context, m: Z3Model) -> *const c_char;
}

extern "C" fn silent_error_handler(_ctx: Z3Context, _code: c_uint) {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtOutcome {
    Unsat,
    Sat {
        ints: BTreeMap<String, i64>,
        raw_model: String,
    },
    Unknown(String),
}

/// Returns the statically-linked Z3 version identifier (e.g. `z3-4.17.0-static` or `z3-5.3.1-static`).
pub fn z3_version_string() -> String {
    let (mut maj, mut min, mut build, mut rev) = (0u32, 0u32, 0u32, 0u32);
    unsafe {
        Z3_get_version(&mut maj, &mut min, &mut build, &mut rev);
    }
    format!("z3-{maj}.{min}.{build}-static")
}

/// Verifies the embedded Z3 solver initializes and solves a trivial query.
pub fn check_solver_ready() -> Result<String, String> {
    let smt = "(declare-const x Int)(assert (= x 42))";
    match check_smt2(smt, 2_000)? {
        SmtOutcome::Sat { ints, .. } if ints.get("x") == Some(&42) => Ok(z3_version_string()),
        other => Err(format!("unexpected Z3 self-check outcome: {other:?}")),
    }
}

struct Z3Session {
    ctx: Z3Context,
    solver: Z3Solver,
}

impl Z3Session {
    fn new(timeout_ms: u32) -> Result<Self, String> {
        let c_timeout_key = CString::new("timeout").map_err(|e| e.to_string())?;
        let c_timeout_val = CString::new(timeout_ms.to_string()).map_err(|e| e.to_string())?;
        unsafe {
            let cfg = Z3_mk_config();
            if cfg.is_null() {
                return Err("Z3_mk_config returned null".to_string());
            }
            Z3_set_param_value(cfg, c_timeout_key.as_ptr(), c_timeout_val.as_ptr());
            let ctx = Z3_mk_context(cfg);
            Z3_del_config(cfg);
            if ctx.is_null() {
                return Err("Z3_mk_context returned null".to_string());
            }
            Z3_set_error_handler(ctx, Some(silent_error_handler));
            let solver = Z3_mk_solver(ctx);
            Z3_solver_inc_ref(ctx, solver);
            Ok(Self { ctx, solver })
        }
    }

    unsafe fn last_error(&self) -> Option<String> {
        let err = unsafe { Z3_get_error_code(self.ctx) };
        if err == 0 {
            return None;
        }
        let msg_ptr = unsafe { Z3_get_error_msg(self.ctx, err) };
        if msg_ptr.is_null() {
            return Some(format!("Z3 error code {err}"));
        }
        Some(unsafe { CStr::from_ptr(msg_ptr) }.to_string_lossy().into_owned())
    }

    unsafe fn extract_model_string(&self) -> String {
        let model = unsafe { Z3_solver_get_model(self.ctx, self.solver) };
        if model.is_null() {
            return String::new();
        }
        unsafe { Z3_model_inc_ref(self.ctx, model) };
        let s_ptr = unsafe { Z3_model_to_string(self.ctx, model) };
        let raw = if s_ptr.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(s_ptr) }.to_string_lossy().into_owned()
        };
        unsafe { Z3_model_dec_ref(self.ctx, model) };
        raw
    }
}

impl Drop for Z3Session {
    fn drop(&mut self) {
        unsafe {
            Z3_solver_dec_ref(self.ctx, self.solver);
            Z3_del_context(self.ctx);
        }
    }
}

/// Evaluates an SMT-LIB2 assertion script using the embedded statically-linked Z3 solver.
pub fn check_smt2(smt2: &str, timeout_ms: u32) -> Result<SmtOutcome, String> {
    let c_smt = CString::new(smt2).map_err(|e| format!("NUL byte in SMT-LIB2 input: {e}"))?;
    let session = Z3Session::new(timeout_ms)?;

    unsafe {
        Z3_solver_from_string(session.ctx, session.solver, c_smt.as_ptr());
        if let Some(msg) = session.last_error() {
            return Err(format!("Z3 parse/assert error: {msg}"));
        }
        let res = Z3_solver_check(session.ctx, session.solver);
        Ok(interpret_z3_result(&session, res))
    }
}

unsafe fn interpret_z3_result(session: &Z3Session, res: c_int) -> SmtOutcome {
    if res == Z3_L_FALSE {
        return SmtOutcome::Unsat;
    }
    if res != Z3_L_TRUE {
        return SmtOutcome::Unknown("Z3 returned l_undef (timeout or incomplete)".to_string());
    }
    let raw_model = unsafe { session.extract_model_string() };
    let ints = parse_z3_model_ints(&raw_model);
    SmtOutcome::Sat { ints, raw_model }
}

/// Parses `Z3_model_to_string` output (both `x -> 3` and `(define-fun x () Int 3)` formats).
fn parse_z3_model_ints(raw: &str) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    let arrow_re = regex::Regex::new(
        r"(?m)^\s*([A-Za-z0-9_.:@$-]+)\s*->\s*(?:\(\s*-\s*(\d+)\s*\)|(-?\d+))\s*$",
    )
    .expect("valid regex");
    let def_re = regex::Regex::new(
        r"(?s)\(define-fun\s+\|?([A-Za-z0-9_.:@$-]+)\|?\s+\(\)\s+Int\s+(?:\(\s*-\s*(\d+)\s*\)|(-?\d+))\s*\)",
    )
    .expect("valid regex");
    collect_model_captures(&arrow_re, raw, &mut out);
    collect_model_captures(&def_re, raw, &mut out);
    out
}

fn collect_model_captures(re: &regex::Regex, raw: &str, out: &mut BTreeMap<String, i64>) {
    for cap in re.captures_iter(raw) {
        if let Some(val) = parse_signed_capture(&cap) {
            out.insert(cap[1].to_string(), val);
        }
    }
}

fn parse_signed_capture(cap: &regex::Captures<'_>) -> Option<i64> {
    if let Some(neg) = cap.get(2) {
        return neg.as_str().parse::<i64>().ok().map(|v| -v);
    }
    cap.get(3)?.as_str().parse::<i64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_z3_initializes_and_solves() {
        let ver = check_solver_ready().expect("embedded Z3 should initialize");
        assert!(ver.starts_with("z3-"), "unexpected version: {ver}");
        assert!(ver.ends_with("-static"), "unexpected version: {ver}");
    }

    #[test]
    fn static_z3_proves_unsat_and_extracts_sat_model() {
        let unsat = check_smt2("(declare-const a Int)(assert (> a 5))(assert (< a 2))", 2_000)
            .expect("unsat query");
        assert_eq!(unsat, SmtOutcome::Unsat);

        let sat = check_smt2("(declare-const k Int)(assert (= k 7))", 2_000).expect("sat query");
        match sat {
            SmtOutcome::Sat { ints, .. } => assert_eq!(ints.get("k"), Some(&7)),
            other => panic!("expected Sat, got {other:?}"),
        }
    }
}
