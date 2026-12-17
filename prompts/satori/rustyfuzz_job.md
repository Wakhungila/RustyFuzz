Convert the supplied hypothesis into a RustyFuzzJobSpec JSON object.

Rules:
- Use only the supplied hypothesis and context.
- Each sequence step must have an actor, action, target, and calldata hint. Use explicit 0x addresses and hex calldata when known.
- The objective must state a measurable evil: for example, attacker profit, protocol insolvency, or an unauthorized state change.
- The success condition must name an executable invariant or assertion.
- Do not claim the job is validated. Only the Rust engine can execute it.
- Return strict JSON only.
