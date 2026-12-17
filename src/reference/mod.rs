// START_MODULE_CONTRACT
// Module: M-REFERENCE
// Purpose: Independent pure-Rust reference oracles for all 3 SpecBank pilots (written directly from SPEC.md §6).
// Scope: Dispatches eval(pilot, input) to price, hygiene, and swm reference implementations.
// Depends: M-PILOT, M-EXEC
// Links: R-PILOT-PRICE, R-PILOT-HYGIENE, R-PILOT-SWM, R-DIFF
// END_MODULE_CONTRACT
// START_MODULE_MAP
// price   independent Rust oracle for ru-price-normalizer
// hygiene independent Rust oracle for ru-text-hygiene
// swm     independent Rust oracle for swm-frame-codec
// eval    dispatch by PilotId to the corresponding reference oracle
// END_MODULE_MAP

pub mod hygiene;
pub mod price;
pub mod swm;

use crate::exec::Outcome;
use crate::pilot::PilotId;

pub fn eval(p: PilotId, input: &[u8]) -> Outcome {
    match p {
        PilotId::RuPriceNormalizer => price::eval(input),
        PilotId::RuTextHygiene => hygiene::eval(input),
        PilotId::SwmFrameCodec => swm::eval(input),
    }
}
