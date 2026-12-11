//! ZKAP release staging utilities.
//!
//! Native proof generation runs through `zkap-zkp-core`: the bindings load
//! `zkap_zkp_core::ArtifactSet` and call `zkap_zkp_core::prove_bundles` /
//! `zkap_zkp_core::verify`. This crate only stages the circuit release bundle's
//! flat layout into manifest-compatible directories, and holds the wire formats
//! the node and mobile bindings share.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod release;
mod wire;

pub use error::ReleaseError;
pub use release::{load_release, load_witness_gen, LoadedRelease, ReleasePins, StagedWitnessGen};
pub use wire::{decode_witness_bundles, proof_from_words, proof_words};
