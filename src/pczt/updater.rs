use core::fmt;

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Anchor, MerklePath, ProofGenerationKey};

use super::{Bundle, Output, Spend, Zip32Derivation};

impl Bundle {
    /// Updates the bundle with information provided in the given closure.
    pub fn update_with<F>(&mut self, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(Updater<'_>) -> Result<(), UpdaterError>,
    {
        f(Updater(self))
    }
}

/// An updater for a Sapling PCZT bundle.
pub struct Updater<'a>(&'a mut Bundle);

impl Updater<'_> {
    /// Provides read access to the bundle being updated.
    pub fn bundle(&self) -> &Bundle {
        self.0
    }

    /// Installs the real bundle anchor for a deferred-anchor bundle ([ZIP 374]), replacing
    /// the empty-tree placeholder and clearing the deferral so the Prover uses this anchor.
    ///
    /// Returns [`UpdaterError::AnchorNotDeferred`] if the bundle's anchor is not deferred,
    /// including when it was already installed, and [`UpdaterError::SpendAlreadyProven`]
    /// if a spend already has a proof, which commits to the previous anchor.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    pub fn set_anchor(&mut self, anchor: Anchor) -> Result<(), UpdaterError> {
        if !self.0.anchor_deferred {
            return Err(UpdaterError::AnchorNotDeferred);
        }
        if self.0.spends.iter().any(|spend| spend.zkproof.is_some()) {
            return Err(UpdaterError::SpendAlreadyProven);
        }
        self.0.anchor = anchor;
        self.0.anchor_deferred = false;
        Ok(())
    }

    /// Updates the spend at the given index with information provided in the given
    /// closure.
    pub fn update_spend_with<F>(&mut self, index: usize, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(SpendUpdater<'_>) -> Result<(), UpdaterError>,
    {
        f(SpendUpdater(
            self.0
                .spends
                .get_mut(index)
                .ok_or(UpdaterError::InvalidIndex)?,
        ))
    }

    /// Updates the output at the given index with information provided in the given
    /// closure.
    pub fn update_output_with<F>(&mut self, index: usize, f: F) -> Result<(), UpdaterError>
    where
        F: FnOnce(OutputUpdater<'_>) -> Result<(), UpdaterError>,
    {
        f(OutputUpdater(
            self.0
                .outputs
                .get_mut(index)
                .ok_or(UpdaterError::InvalidIndex)?,
        ))
    }
}

/// An updater for a Sapling PCZT spend.
pub struct SpendUpdater<'a>(&'a mut Spend);

impl SpendUpdater<'_> {
    /// Installs the Merkle witness for the spent note. Required for a deferred-anchor
    /// bundle ([ZIP 374]), whose spends are built with no witness; the Prover role requires
    /// it.
    ///
    /// Returns [`UpdaterError::MismatchedWitnessPosition`] if the spend records the note's
    /// position and the witness is for another one, since the nullifier commits to that
    /// position.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    pub fn set_witness(&mut self, witness: MerklePath) -> Result<(), UpdaterError> {
        match self.0.position {
            Some(position) if position != witness.position() => {
                Err(UpdaterError::MismatchedWitnessPosition)
            }
            _ => {
                self.0.position = Some(witness.position());
                self.0.witness = Some(witness);
                Ok(())
            }
        }
    }

    /// Sets the proof generation key for this spend.
    ///
    /// Returns an error if the proof generation key does not match the spend.
    pub fn set_proof_generation_key(
        &mut self,
        proof_generation_key: ProofGenerationKey,
    ) -> Result<(), UpdaterError> {
        // TODO: Verify that the proof generation key matches the spend, if possible.
        self.0.proof_generation_key = Some(proof_generation_key);
        Ok(())
    }

    /// Sets the ZIP 32 derivation path for the spent note's signing key.
    pub fn set_zip32_derivation(&mut self, derivation: Zip32Derivation) {
        self.0.zip32_derivation = Some(derivation);
    }

    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// An updater for a Sapling PCZT output.
pub struct OutputUpdater<'a>(&'a mut Output);

impl OutputUpdater<'_> {
    /// Sets the ZIP 32 derivation path for the new note's signing key.
    pub fn set_zip32_derivation(&mut self, derivation: Zip32Derivation) {
        self.0.zip32_derivation = Some(derivation);
    }

    /// Sets the user-facing address that the new note is being sent to.
    pub fn set_user_address(&mut self, user_address: String) {
        self.0.user_address = Some(user_address);
    }

    /// Stores the given proprietary value at the given key.
    pub fn set_proprietary(&mut self, key: String, value: Vec<u8>) {
        self.0.proprietary.insert(key, value);
    }
}

/// Errors that can occur while updating a Sapling bundle in a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum UpdaterError {
    /// The bundle's anchor is not deferred, so it cannot be replaced.
    AnchorNotDeferred,
    /// An out-of-bounds index was provided when looking up a spend or output.
    InvalidIndex,
    /// The provided witness is for a position other than the spent note's.
    MismatchedWitnessPosition,
    /// A spend already has a proof, which commits to the bundle's current anchor.
    SpendAlreadyProven,
    /// The provided `proof_generation_key` does not match the spend.
    WrongProofGenerationKey,
}

impl fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            UpdaterError::AnchorNotDeferred => {
                write!(
                    f,
                    "the bundle's anchor is not deferred, so it cannot be replaced"
                )
            }
            UpdaterError::InvalidIndex => write!(f, "Spend or output index is out-of-bounds"),
            UpdaterError::MismatchedWitnessPosition => {
                write!(
                    f,
                    "the witness is for a position other than the spent note's"
                )
            }
            UpdaterError::SpendAlreadyProven => {
                write!(
                    f,
                    "a spend already has a proof for the bundle's current anchor"
                )
            }
            UpdaterError::WrongProofGenerationKey => {
                write!(f, "`proof_generation_key` does not own the spent note")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for UpdaterError {}
