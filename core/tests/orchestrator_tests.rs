use pqcanary_core::scanner::orchestrator::MasterOrchestrator;

#[test]
fn test_master_orchestrator_initialization() {
    let _orchestrator = MasterOrchestrator::new(".");
    // In a real execution environment with Cargo, this test ensures the orchestrator
    // memory footprint and pointer initialization for the 8 deep engines doesn't panic.
}

#[test]
fn test_concolic_vulnerability_detection() {
    use pqcanary_core::scanner::concolic::z3_bridge::{Z3Result, Z3SolverSession};

    let orchestrator = MasterOrchestrator::new(".");
    let vulnerable_snippet = "
        function check_auth(key) {
            if (key === 0xDEADBEEF) {
                grant_admin();
            }
        }
    ";
    let result = orchestrator.execute_concolic_target(vulnerable_snippet);
    assert!(result.is_some());
    let msg = result.unwrap();
    eprintln!("CONCOLIC_OUTPUT: {}", msg);

    if let Ok(mut z3) = Z3SolverSession::new() {
        // When z3 is installed on the host, concolic execution must succeed (never error)
        assert!(
            msg.contains("CONCOLIC") && !msg.contains("Concolic engine error"),
            "Expected live Z3 concolic execution to succeed, got: {}",
            msg
        );
        // End-to-end SSA lift + symbolic branch + live Z3 witness on array indexing OOB
        let oob_snippet = "
            function copy_key_slice(buf, idx) {
                if (idx === 200) {
                    let x = buf[idx];
                    return x;
                }
            }
        ";
        let oob_msg = orchestrator.execute_concolic_target(oob_snippet).unwrap_or_default();
        eprintln!("CONCOLIC_OOB_OUTPUT: {}", oob_msg);
        assert!(
            oob_msg.contains("CRITICAL") && oob_msg.contains("overflow"),
            "Live Z3 concolic engine must prove symbolic buffer overflow end-to-end, got: {}",
            oob_msg
        );
        // Verify end-to-end live Z3 bitvector witness synthesis
        let q = z3
            .query("(declare-const key (_ BitVec 64))\n(assert (= key #x00000000deadbeef))\n")
            .expect("live Z3 query");
        match q {
            Z3Result::Sat(model) => {
                assert_eq!(
                    model.get("key").map(String::as_str),
                    Some("#x00000000deadbeef"),
                    "Live Z3 must synthesize exact 64-bit witness"
                );
            }
            other => panic!("Expected Z3Result::Sat, got {:?}", other),
        }
        let unsat = z3
            .query("(declare-const a (_ BitVec 8))\n(assert (= a #x01))\n(assert (= a #x02))\n")
            .expect("live Z3 unsat query");
        assert_eq!(unsat, Z3Result::Unsat);
        z3.shutdown();
    } else {
        assert!(msg.contains("CONCOLIC") || msg.contains("Concolic engine error"));
    }
}

#[test]
fn test_memory_sandbox_isolation() {
    let orchestrator = MasterOrchestrator::new(".");
    let report = orchestrator.run_memory_sandbox_test();
    // The formal sandbox should explicitly catch memory safety violations
    assert!(report.contains("VIOLATIONS DETECTED"));
    assert!(report.contains("HeapOverflow") || report.contains("UseAfterFree") || report.contains("OutOfBounds"));
}
