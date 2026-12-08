use core::fmt;

use rand::{CryptoRng, Rng};

use crate::{
    prover::{OutputProver, SpendProver},
    value::NoteValue,
    Anchor, Node, Note, Rseed,
};

impl super::Bundle {
    /// Adds a proof to this PCZT bundle.
    pub fn create_proofs<S, O, R: Rng + CryptoRng>(
        &mut self,
        spend_prover: &S,
        output_prover: &O,
        mut rng: R,
    ) -> Result<(), ProverError>
    where
        S: SpendProver,
        O: OutputProver,
    {
        // A deferred-anchor bundle still carries the empty-tree placeholder as its anchor;
        // the real anchor must first be installed through the Updater role, which clears
        // the deferral. Proving against the placeholder would produce invalid proofs.
        if self.anchor_deferred && !self.spends.is_empty() {
            return Err(ProverError::AnchorDeferred);
        }

        for spend in &mut self.spends {
            let proof_generation_key = spend
                .proof_generation_key
                .clone()
                .ok_or(ProverError::MissingProofGenerationKey)?;

            let note = Note::from_parts(
                spend.recipient.ok_or(ProverError::MissingRecipient)?,
                spend.value.ok_or(ProverError::MissingValue)?,
                spend.rseed.ok_or(ProverError::MissingRandomSeed)?,
            );

            let alpha = spend.alpha.ok_or(ProverError::MissingSpendAuthRandomizer)?;

            let rcv = spend
                .rcv
                .clone()
                .ok_or(ProverError::MissingValueCommitTrapdoor)?;

            let merkle_path = spend.witness.clone().ok_or(ProverError::MissingWitness)?;

            // The Spend circuit does not constrain the anchor of a zero-valued note.
            if note.value() != NoteValue::ZERO
                && Anchor::from(merkle_path.root(Node::from_cmu(&note.cmu()))) != self.anchor
            {
                return Err(ProverError::WitnessAnchorMismatch);
            }

            let circuit = S::prepare_circuit(
                proof_generation_key,
                *note.recipient().diversifier(),
                *note.rseed(),
                note.value(),
                alpha,
                rcv,
                self.anchor.inner(),
                merkle_path,
            )
            .ok_or(ProverError::InvalidDiversifier)?;

            let proof = spend_prover.create_proof(circuit, &mut rng);
            spend.zkproof = Some(S::encode_proof(proof));
        }

        for output in &mut self.outputs {
            let recipient = output.recipient.ok_or(ProverError::MissingRecipient)?;
            let value = output.value.ok_or(ProverError::MissingValue)?;

            let note = Note::from_parts(
                recipient,
                value,
                output
                    .rseed
                    .map(Rseed::AfterZip212)
                    .ok_or(ProverError::MissingRandomSeed)?,
            );

            let esk = note.generate_or_derive_esk(&mut rng);
            let rcm = note.rcm();

            let rcv = output
                .rcv
                .clone()
                .ok_or(ProverError::MissingValueCommitTrapdoor)?;

            let circuit = O::prepare_circuit(&esk, recipient, rcm, value, rcv);
            let proof = output_prover.create_proof(circuit, &mut rng);
            output.zkproof = Some(O::encode_proof(proof));
        }

        Ok(())
    }
}

/// Errors that can occur while creating Sapling proofs for a PCZT.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProverError {
    /// The bundle's anchor is deferred ([ZIP 374]); it must be installed through the
    /// Updater role before proving.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    AnchorDeferred,
    /// The `recipient` field has an invalid diversifier.
    ///
    /// This should instead present as a [`ParseError::InvalidRecipient`] earlier on when
    /// processing a PCZT.
    ///
    /// [`ParseError::InvalidRecipient`]: super::ParseError::InvalidRecipient
    InvalidDiversifier,
    /// The Prover role requires all `proof_generation_key` fields to be set.
    MissingProofGenerationKey,
    /// The Prover role requires all `rseed` fields to be set.
    MissingRandomSeed,
    /// The Prover role requires all `recipient` fields to be set.
    MissingRecipient,
    /// The Prover role requires all `alpha` fields to be set.
    MissingSpendAuthRandomizer,
    /// The Prover role requires all `value` fields to be set.
    MissingValue,
    /// The Prover role requires all `rcv` fields to be set.
    MissingValueCommitTrapdoor,
    /// The Prover role requires all `witness` fields to be set.
    MissingWitness,
    /// A spend's `witness` does not root its note to the bundle's anchor.
    WitnessAnchorMismatch,
}

impl fmt::Display for ProverError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ProverError::AnchorDeferred => {
                write!(f, "the anchor must be installed before the Prover role")
            }
            ProverError::InvalidDiversifier => {
                write!(f, "`recipient` has invalid diversifier")
            }
            ProverError::MissingProofGenerationKey => {
                write!(f, "`proof_generation_key` must be set for the Prover role")
            }
            ProverError::MissingRandomSeed => {
                write!(f, "`rseed` fields must be set for the Prover role")
            }
            ProverError::MissingRecipient => {
                write!(f, "`recipient` fields must be set for the Prover role")
            }
            ProverError::MissingSpendAuthRandomizer => {
                write!(f, "`alpha` must be set for the Prover role")
            }
            ProverError::MissingValue => {
                write!(f, "`value` fields must be set for the Prover role")
            }
            ProverError::MissingValueCommitTrapdoor => {
                write!(f, "`rcv` must be set for the Prover role")
            }
            ProverError::MissingWitness => write!(f, "`witness` must be set for the Prover role"),
            ProverError::WitnessAnchorMismatch => {
                write!(
                    f,
                    "a spend's `witness` does not root its note to the anchor"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ProverError {}
