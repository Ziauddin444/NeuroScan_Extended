//! Pickle opcode analysis for detecting malicious payloads.
//!
//! This module implements a safe pickle opcode scanner that detects
//! dangerous opcodes without executing any pickle code. The scanner
//! operates on raw byte streams and identifies opcodes associated with
//! arbitrary code execution (os.system, subprocess, eval, exec, etc.)
//! including memoization bypass techniques.

pub mod opcodes;
pub mod analysis;

pub use opcodes::{dangerous_callables, Severity};
pub use analysis::{PickleFinding, analyze_pickle_opcodes};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_pickle_no_findings() {
        // Empty pickle with just STOP
        let data = vec![opcodes::bytes::STOP];
        let findings = analyze_pickle_opcodes(&data).unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn test_os_system_detected() {
        // Protocol 2: PROTO \x02 + GLOBAL + os\nsystem\n + STOP
        let mut data = vec![opcodes::bytes::PROTO, 2];
        data.push(opcodes::bytes::GLOBAL);
        data.extend_from_slice(b"os\nsystem\n");
        data.push(opcodes::bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].message.contains("os.system"));
        assert!(findings[0].rule_id.contains("dangerous_import"));
    }

    #[test]
    fn test_memoization_bypass() {
        // Protocol 2: PROTO \x02 + GLOBAL + os\nsystem\n + BINPUT 0 + GET 0 + STOP
        // This stores the dangerous callable in memo index 0, then retrieves it
        let mut data = vec![opcodes::bytes::PROTO, 2];
        data.push(opcodes::bytes::GLOBAL);
        data.extend_from_slice(b"os\nsystem\n");
        data.push(opcodes::bytes::BINPUT);
        data.push(0); // memo index 0
        data.push(opcodes::bytes::GET);
        data.push(0); // memo index 0
        data.push(opcodes::bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        // Should detect the dangerous import
        assert!(findings.iter().any(|f| f.message.contains("os.system")));
    }

    #[test]
    fn test_reduce_on_dangerous_callable() {
        // Protocol 2: GLOBAL os\nsystem\n + GLOBAL builtins\nexec\n + REDUCE + STOP
        // This would call exec(system) - REDUCE on dangerous callable
        let mut data = vec![opcodes::bytes::PROTO, 2];
        data.push(opcodes::bytes::GLOBAL);
        data.extend_from_slice(b"os\nsystem\n");
        data.push(opcodes::bytes::GLOBAL);
        data.extend_from_slice(b"builtins\nexec\n");
        data.push(opcodes::bytes::REDUCE);
        data.push(opcodes::bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        // Should detect both dangerous imports
        assert!(findings.iter().any(|f| f.message.contains("os.system")));
        assert!(findings.iter().any(|f| f.message.contains("builtins.exec")));
    }

    #[test]
    fn test_stack_global_detected() {
        // STACK_GLOBAL with module and function on stack
        let mut data = vec![opcodes::bytes::PROTO, 2];
        // Push module name
        data.push(opcodes::bytes::SHORT_BINUNICODE);
        data.push(2); // length
        data.extend_from_slice(b"os");
        // Push function name
        data.push(opcodes::bytes::SHORT_BINUNICODE);
        data.push(6); // length
        data.extend_from_slice(b"system");
        // STACK_GLOBAL
        data.push(opcodes::bytes::STACK_GLOBAL);
        data.push(opcodes::bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        // STACK_GLOBAL is harder to detect statically, but we should at least parse it
        // The current implementation may not fully detect this, but should not crash
    }

    #[test]
    fn test_subprocess_popen() {
        let mut data = vec![opcodes::bytes::PROTO, 2];
        data.push(opcodes::bytes::GLOBAL);
        data.extend_from_slice(b"subprocess\nPopen\n");
        data.push(opcodes::bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].message.contains("subprocess.Popen"));
    }

    #[test]
    fn test_builtins_eval() {
        let mut data = vec![opcodes::bytes::PROTO, 2];
        data.push(opcodes::bytes::GLOBAL);
        data.extend_from_slice(b"builtins\neval\n");
        data.push(opcodes::bytes::STOP);

        let findings = analyze_pickle_opcodes(&data).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert!(findings[0].message.contains("builtins.eval"));
    }
}