// START_MODULE_CONTRACT
// Module: M-LIB (crate root)
// Purpose: declare every SpecBank library module; no logic lives here.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// build_info (compile-time provenance from build.rs)
// error abi exec audit compiler | fsx ledger bank witness
// schema oracle doctor | pilot reference laws
// bench custom diff inbox runtime serve ui
// END_MODULE_MAP

pub mod build_info {
    include!(concat!(env!("OUT_DIR"), "/built_provenance.rs"));
}

pub mod abi;
pub mod audit;
pub mod compiler;
pub mod error;
pub mod exec;

pub mod bank;
pub mod fsx;
pub mod ledger;
pub mod witness;

pub mod doctor;
pub mod oracle;
pub mod schema;

pub mod laws;
pub mod pilot;
pub mod reference;

pub mod bench;
pub mod custom;
pub mod diff;
pub mod inbox;
pub mod runtime;
pub mod serve;
pub mod ui;
