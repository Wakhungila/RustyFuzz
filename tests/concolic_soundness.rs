use revm::primitives::U256;
use rusty_fuzz::common::types::{ComparisonOperand, SymbolicExpression, TaintSource, Waypoint};
use rusty_fuzz::engine::concolic::ConcolicSolver;

fn eval_cmp(op: u8, lhs: U256, rhs: U256) -> bool {
    match op {
        0x10 => lhs < rhs, // LT
        0x11 => lhs > rhs, // GT
        0x12 => {
            // SLT
            let sl = lhs >> 255 == U256::ONE;
            let sr = rhs >> 255 == U256::ONE;
            if sl != sr {
                sl
            } else {
                lhs < rhs
            }
        }
        0x13 => {
            // SGT
            let sl = lhs >> 255 == U256::ONE;
            let sr = rhs >> 255 == U256::ONE;
            if sl != sr {
                sr
            } else {
                lhs > rhs
            }
        }
        0x14 => lhs == rhs, // EQ
        _ => false,
    }
}

#[test]
fn solved_hint_flips_branch_condition() {
    // Case 1: EQ comparison, tainted LHS, currently false -> flip to true
    let wp = Waypoint::Comparison {
        op: 0x14,
        lhs: U256::from(7),
        rhs: U256::from(42),
        pc: 11,
        calldata_offset: None,
        condition: false,
        hit: false,
        taint_source: Some(TaintSource::Calldata(4)),
        tainted_operand: ComparisonOperand::Lhs,
        lhs_expression: Some(SymbolicExpression::Source(TaintSource::Calldata(4))),
        rhs_expression: Some(SymbolicExpression::Constant(U256::from(42))),
        branch_distance: Some(U256::from(35)),
    };
    let hint = ConcolicSolver::default().solve_hint(0, &wp).expect("hint");
    let solved = U256::from_be_bytes(hint.word);
    // original condition false; flipped means comparison must now hold
    assert!(
        eval_cmp(wp_op(&wp), solved, U256::from(42)),
        "solved value must satisfy flipped condition"
    );

    // Case 2: LT comparison, tainted LHS, currently true -> flip to false
    let wp2 = Waypoint::Comparison {
        op: 0x10,
        lhs: U256::from(5),
        rhs: U256::from(10),
        pc: 22,
        calldata_offset: None,
        condition: true,
        hit: true,
        taint_source: Some(TaintSource::Calldata(0)),
        tainted_operand: ComparisonOperand::Lhs,
        lhs_expression: Some(SymbolicExpression::Source(TaintSource::Calldata(0))),
        rhs_expression: Some(SymbolicExpression::Constant(U256::from(10))),
        branch_distance: Some(U256::from(5)),
    };
    if let Some(hint) = ConcolicSolver::default().solve_hint(0, &wp2) {
        let solved = U256::from_be_bytes(hint.word);
        // flipped condition is false
        assert!(
            !eval_cmp(0x10, solved, U256::from(10)),
            "solved value must NOT satisfy original (flipped) condition"
        );
    }
}

fn wp_op(wp: &Waypoint) -> u8 {
    match wp {
        Waypoint::Comparison { op, .. } => *op,
        _ => 0,
    }
}
