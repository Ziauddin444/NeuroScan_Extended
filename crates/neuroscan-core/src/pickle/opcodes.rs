//! Pickle opcodes and their security classifications.

use std::collections::HashMap;
use std::sync::OnceLock;
use serde::{Deserialize, Serialize};

/// Pickle opcode bytes as defined by the pickle protocol.
#[allow(dead_code)]
pub mod bytes {
    // Protocol opcodes
    pub const PROTO: u8 = 0x80;
    pub const FRAME: u8 = 0x95;

    // Stack manipulation
    pub const POP: u8 = 0x00;
    pub const POP_MARK: u8 = 0x01;
    pub const DUP: u8 = 0x02;

    // Mark object
    pub const MARK: u8 = 0x28;

    // Persistent ID
    pub const PERSID: u8 = 0x50;
    pub const BINPERSID: u8 = 0x51;

    // Global / import
    pub const GLOBAL: u8 = 0x63;
    pub const STACK_GLOBAL: u8 = 0x93;

    // Build / instantiate
    pub const BUILD: u8 = 0x62;
    pub const REDUCE: u8 = 0x52;
    pub const INST: u8 = 0x69;
    pub const OBJ: u8 = 0x6f;
    pub const NEWOBJ: u8 = 0x81;
    pub const NEWOBJ_EX: u8 = 0x94;

    // Function call
    pub const CALL: u8 = 0x63; // Same as GLOBAL in protocol 0, different in protocol 2+
    pub const CALL_FUNCTION: u8 = 0x84;
    pub const CALL_METHOD: u8 = 0x85;
    pub const CALL_FUNCTION_EX: u8 = 0x86;
    pub const CALL_FUNCTION_KW: u8 = 0x87;

    // Attribute access
    pub const GETATTR: u8 = 0x67;
    pub const SETATTR: u8 = 0x73;

    // Import / module
    pub const IMPORT: u8 = 0x69; // Same as INST in some protocols

    // Stop
    pub const STOP: u8 = 0x2e;

    // Memoization
    pub const PUT: u8 = 0x70;
    pub const BINPUT: u8 = 0x71;
    pub const LONG_BINPUT: u8 = 0x72;
    pub const GET: u8 = 0x67;
    pub const BINGET: u8 = 0x68;
    pub const LONG_BINGET: u8 = 0x69;

    // Extensions
    pub const EXT1: u8 = 0x82;
    pub const EXT2: u8 = 0x83;
    pub const EXT4: u8 = 0x84;

    // String/bytes/unicode (protocol 1+)
    pub const STRING: u8 = 0x53;
    pub const BINSTRING: u8 = 0x54;
    pub const SHORT_BINSTRING: u8 = 0x55;
    pub const BINBYTES: u8 = 0x42;
    pub const SHORT_BINBYTES: u8 = 0x43;
    pub const BINUNICODE: u8 = 0x58;
    pub const SHORT_BINUNICODE: u8 = 0x59;

    // Integers
    pub const INT: u8 = 0x49;
    pub const BININT: u8 = 0x4a;
    pub const BININT1: u8 = 0x4b;
    pub const BININT2: u8 = 0x4c;
    pub const LONG: u8 = 0x4c;
    pub const LONG1: u8 = 0x8a;
    pub const LONG4: u8 = 0x8b;

    // Floats
    pub const FLOAT: u8 = 0x46;
    pub const BINFLOAT: u8 = 0x47;

    // None/True/False
    pub const NONE: u8 = 0x4e;
    pub const NEWTRUE: u8 = 0x88;
    pub const NEWFALSE: u8 = 0x89;

    // List/Tuple/Dict/Set
    pub const LIST: u8 = 0x5d;
    pub const EMPTY_LIST: u8 = 0x5d;
    pub const TUPLE: u8 = 0x54;
    pub const EMPTY_TUPLE: u8 = 0x29;
    pub const DICT: u8 = 0x64;
    pub const EMPTY_DICT: u8 = 0x7d;
    pub const SET: u8 = 0x53;
    pub const EMPTY_SET: u8 = 0x53;

    // Unicode
    pub const UNICODE: u8 = 0x56;
}

/// Severity classification for pickle findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Direct code execution capability (eval, exec, system, Popen).
    Critical,
    /// Dangerous capability that could lead to code execution (importlib, ctypes).
    High,
    /// Potentially dangerous but context-dependent (pickle.loads, sys.modules).
    Medium,
    /// Suspicious but not directly exploitable (attribute access on dangerous types).
    Low,
}

/// Dangerous module/function combinations that indicate code execution.
///
/// These are the primary indicators of malicious pickle payloads.
/// The scanner flags any GLOBAL/STACK_GLOBAL that references these.
fn dangerous_callables_map() -> HashMap<&'static str, Vec<&'static str>> {
    let mut m = HashMap::new();
    // os module
    m.insert("os", vec!["system", "popen", "popen2", "popen3", "popen4", "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "spawn", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "startfile", "fork", "forkpty", "kill", "killpg"]);
    // subprocess module
    m.insert("subprocess", vec!["Popen", "call", "check_call", "check_output", "run", "getstatusoutput", "getoutput"]);
    // builtins
    m.insert("builtins", vec!["eval", "exec", "compile", "__import__", "open", "getattr", "setattr", "delattr", "globals", "locals", "vars", "dir", "breakpoint"]);
    m.insert("__builtin__", vec!["eval", "exec", "compile", "__import__", "open", "getattr", "setattr", "delattr", "globals", "locals", "vars", "dir"]);
    // pickle/unpickle
    m.insert("pickle", vec!["loads", "load", "Unpickler"]);
    m.insert("_pickle", vec!["loads", "load", "Unpickler"]);
    m.insert("marshal", vec!["loads", "load"]);
    // importlib
    m.insert("importlib", vec!["import_module", "__import__"]);
    m.insert("importlib.util", vec!["module_from_spec", "spec_from_loader"]);
    // sys
    m.insert("sys", vec!["exit", "modules", "path", "meta_path", "path_hooks"]);
    // types
    m.insert("types", vec!["FunctionType", "CodeType", "ModuleType", "MethodType"]);
    // ctypes
    m.insert("ctypes", vec!["CDLL", "WinDLL", "PyDLL", "LibraryLoader", "util.find_library"]);
    // platform
    m.insert("platform", vec!["popen"]);
    // runpy
    m.insert("runpy", vec!["run_module", "run_path"]);
    // code
    m.insert("code", vec!["compile", "exec"]);
    // shlex
    m.insert("shlex", vec!["split"]);
    // commands (deprecated)
    m.insert("commands", vec!["getstatusoutput", "getoutput"]);
    m
}

/// Get the dangerous callables map (lazily initialized).
pub fn dangerous_callables() -> &'static HashMap<&'static str, Vec<&'static str>> {
    static MAP: OnceLock<HashMap<&'static str, Vec<&'static str>>> = OnceLock::new();
    MAP.get_or_init(dangerous_callables_map)
}

/// Check if a module/function pair is considered dangerous.
pub fn is_dangerous_import(module: &str, function: &str) -> bool {
    for (mod_name, funcs) in dangerous_callables().iter() {
        if module == *mod_name || module.starts_with(&format!("{}.", mod_name)) {
            if funcs.contains(&function) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_os_system_detected() {
        assert!(is_dangerous_import("os", "system"));
        assert!(is_dangerous_import("os", "popen"));
        assert!(is_dangerous_import("os", "execv"));
    }

    #[test]
    fn test_subprocess_detected() {
        assert!(is_dangerous_import("subprocess", "Popen"));
        assert!(is_dangerous_import("subprocess", "run"));
        assert!(is_dangerous_import("subprocess", "check_output"));
    }

    #[test]
    fn test_builtins_eval_exec_detected() {
        assert!(is_dangerous_import("builtins", "eval"));
        assert!(is_dangerous_import("builtins", "exec"));
        assert!(is_dangerous_import("builtins", "compile"));
        assert!(is_dangerous_import("__builtin__", "eval"));
    }

    #[test]
    fn test_pickle_detected() {
        assert!(is_dangerous_import("pickle", "loads"));
        assert!(is_dangerous_import("pickle", "load"));
        assert!(is_dangerous_import("_pickle", "loads"));
    }

    #[test]
    fn test_importlib_detected() {
        assert!(is_dangerous_import("importlib", "import_module"));
        assert!(is_dangerous_import("importlib.util", "module_from_spec"));
    }

    #[test]
    fn test_ctypes_detected() {
        assert!(is_dangerous_import("ctypes", "CDLL"));
        assert!(is_dangerous_import("ctypes", "WinDLL"));
    }

    #[test]
    fn test_safe_imports_not_flagged() {
        assert!(!is_dangerous_import("os", "path"));
        assert!(!is_dangerous_import("json", "loads"));
        assert!(!is_dangerous_import("numpy", "array"));
        assert!(!is_dangerous_import("torch", "tensor"));
        assert!(!is_dangerous_import("safe_module", "safe_function"));
    }

    #[test]
    fn test_submodule_matching() {
        // Submodules of dangerous modules should also be flagged
        assert!(is_dangerous_import("os.path", "system"));
        assert!(is_dangerous_import("subprocess.util", "Popen"));
    }
}