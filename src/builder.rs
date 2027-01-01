//! Types and functions for building Sapling transaction components.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::{fmt, iter, marker::PhantomData};

use group::ff::Field;
use incrementalmerkletree::Position;
use rand::{seq::SliceRandom, Rng};
use rand_core::CryptoRng;
use redjubjub::{Binding, SpendAuth};
use zcash_note_encryption::EphemeralKeyBytes;

use crate::{
    bundle::{Authorization, Authorized, Bundle, GrothProofBytes},
    keys::{
        EphemeralSecretKey, ExpandedSpendingKey, FullViewingKey, OutgoingViewingKey,
        SpendAuthorizingKey, SpendValidatingKey,
    },
    note::ExtractedNoteCommitment,
    note_encryption::{sapling_note_encryption, Zip212Enforcement},
    util::generate_random_rseed_internal,
    value::{NoteValue, ValueCommitTrapdoor, ValueCommitment, ValueSum},
    Anchor, Diversifier, MerklePath, Node, Note, Nullifier, PaymentAddress, SaplingIvk,
    NOTE_COMMITMENT_TREE_DEPTH,
};

#[cfg(feature = "circuit")]
use crate::{
    bundle::{OutputDescription, SpendDescription},
    circuit,
    prover::{OutputProver, SpendProver},
    value::{CommitmentSum, TrapdoorSum},
    zip32::ExtendedSpendingKey,
    ProofGenerationKey,
};

/// The minimum number of outputs of [`Padding::DEFAULT`]. See
/// <https://github.com/zcash/zcash/issues/3615>.
const MIN_SHIELDED_OUTPUTS: u8 = 2;

/// An enumeration of rules for Sapling bundle construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleType {
    /// A transactional bundle can have spends and outputs. A builder pads a non-empty
    /// transactional bundle with dummies to the minimums of `padding`.
    Transactional {
        /// A flag that, when set to `true`, indicates that the resulting bundle should be
        /// produced irrespective of whether any spends or outputs have been requested. The
        /// resulting bundle then has at least 1 spend, and at least the minimum numbers of
        /// spends and of outputs of `padding`. If no explicit spends or outputs have been
        /// added, all of the spends and outputs in the resulting bundle will be dummies.
        bundle_required: bool,
        /// The minimum numbers of spends and of outputs to which a builder pads the bundle
        /// with dummies, if the bundle is not empty.
        ///
        /// An observer of the transaction can count the outputs. With [`Padding::DEFAULT`],
        /// a non-empty bundle with zero, one or two genuine outputs has two outputs, so the
        /// number of outputs does not tell the observer which of the three it is. With a
        /// minimum number of outputs below 2, a non-empty bundle can have fewer than two
        /// outputs, or none. An observer who sees fewer than two outputs learns that the
        /// bundle has at most that many genuine outputs.
        ///
        /// The Prover proves a dummy spend against the anchor of the bundle, as it proves a
        /// genuine spend. A caller therefore needs an anchor that is valid on chain for
        /// every bundle that has a spend, even if the only spends are dummies.
        ///
        /// If `bundle_required` is `true` and the caller adds no spend, the bundle has the
        /// minimum number of spends, and at least 1. Each of these spends is a dummy.
        padding: Padding,
    },
    /// A coinbase bundle is required to have no spends. No output padding is performed.
    Coinbase,
}

impl BundleType {
    /// The default bundle type allows both spends and outputs, and does not require a
    /// bundle to be produced if no spends or outputs have been added to the bundle. A builder
    /// pads a non-empty bundle of this type to at least two outputs.
    pub const DEFAULT: BundleType = BundleType::Transactional {
        bundle_required: false,
        padding: Padding::DEFAULT,
    };

    /// Returns the number of logical spends that a builder will produce in constructing a bundle
    /// of this type, given the specified numbers of spends and outputs. The returned number
    /// includes dummy spends.
    ///
    /// - A transactional bundle is empty if `bundle_required` is `false` and both requested
    ///   numbers are 0. The returned number is then 0.
    /// - For any other transactional bundle, the returned number is the greatest of
    ///   `requested_spends`, the minimum number of spends of `padding`, and 1 if
    ///   `bundle_required` is `true`.
    /// - For a coinbase bundle, the returned number is 0.
    ///
    /// Returns an error if the specified number of spends and outputs is incompatible with
    /// this bundle type.
    pub fn num_spends(
        &self,
        requested_spends: usize,
        requested_outputs: usize,
    ) -> Result<usize, &'static str> {
        match self {
            BundleType::Transactional {
                bundle_required,
                padding,
            } => Ok(
                if *bundle_required || requested_spends > 0 || requested_outputs > 0 {
                    requested_spends
                        .max(usize::from(padding.min_spends))
                        .max(usize::from(*bundle_required))
                } else {
                    0
                },
            ),
            BundleType::Coinbase => {
                if requested_spends == 0 {
                    Ok(0)
                } else {
                    Err("Spends not allowed in coinbase bundles")
                }
            }
        }
    }

    /// Returns the number of logical outputs that a builder will produce in constructing a bundle
    /// of this type, given the specified numbers of spends and outputs. The returned number
    /// includes dummy outputs.
    ///
    /// - A transactional bundle is empty if `bundle_required` is `false` and both requested
    ///   numbers are 0. The returned number is then 0.
    /// - For any other transactional bundle, the returned number is the greater of
    ///   `requested_outputs` and the minimum number of outputs of `padding`.
    /// - For a coinbase bundle, the returned number is `requested_outputs`, because a builder
    ///   never pads a coinbase bundle.
    ///
    /// Returns an error if the specified number of spends and outputs is incompatible with
    /// this bundle type.
    pub fn num_outputs(
        &self,
        requested_spends: usize,
        requested_outputs: usize,
    ) -> Result<usize, &'static str> {
        match self {
            BundleType::Transactional {
                bundle_required,
                padding,
            } => Ok(
                if *bundle_required || requested_spends > 0 || requested_outputs > 0 {
                    requested_outputs.max(usize::from(padding.min_outputs))
                } else {
                    0
                },
            ),
            BundleType::Coinbase => {
                if requested_spends == 0 {
                    Ok(requested_outputs)
                } else {
                    Err("Spends not allowed in coinbase bundles")
                }
            }
        }
    }

    /// The numbers of spends and of outputs, in that order, that a builder will produce in
    /// constructing a bundle of this type, given the specified numbers of spends and outputs.
    fn bundle_counts(
        &self,
        requested_spends: usize,
        requested_outputs: usize,
    ) -> Result<(usize, usize), Error> {
        self.num_spends(requested_spends, requested_outputs)
            .and_then(|spends| {
                let outputs = self.num_outputs(requested_spends, requested_outputs)?;
                Ok((spends, outputs))
            })
            .map_err(|_| Error::BundleTypeNotSatisfiable)
    }
}

/// The minimum numbers of spends and outputs that a [`Builder`] pads a non-empty transactional
/// bundle to, with dummies.
///
/// With the same minimums, transactions with different numbers of genuine spends and outputs can have
/// the same shape.
///
/// An observer of the transaction can count the outputs. With [`Padding::DEFAULT`], a non-empty
/// bundle with zero, one or two genuine outputs has two outputs, so the number of outputs does not
/// tell the observer which of the three it is. With a minimum number of outputs below 2, a
/// non-empty bundle can have fewer than two outputs, or none. An observer who sees fewer than two
/// outputs learns that the bundle has at most that many genuine outputs.
///
/// If the bundle type requires a bundle ([`BundleType::Transactional::bundle_required`]) and the
/// caller adds no spend, the bundle has the minimum number of spends, and at least 1. Each of these
/// spends is a dummy. The bundle needs an anchor that is valid on chain.
///
/// Each minimum is at most 255. A builder therefore creates at most 255 dummy spends and at most 255
/// dummy outputs, and a caller that computes a fee adds at most these numbers to the numbers of
/// genuine spends and outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Padding {
    min_spends: u8,
    min_outputs: u8,
}

impl Padding {
    /// No minimum number of spends, and at least two outputs.
    ///
    /// With this padding, a non-empty bundle with zero, one or two genuine outputs has two outputs,
    /// so the number of outputs does not tell an observer which of the three it is.
    pub const DEFAULT: Padding = Padding::new(0, MIN_SHIELDED_OUTPUTS);

    /// Pads a non-empty transactional bundle to at least `min_spends` spends and `min_outputs`
    /// outputs.
    ///
    /// If `min_outputs` is 0 and the caller adds no output, a non-empty bundle has spends and no
    /// outputs.
    ///
    /// The minimum numbers of [`Padding::DEFAULT`] are 0 spends and 2 outputs. An observer of the
    /// transaction can count the outputs. With a minimum of 2, a non-empty bundle with zero, one or
    /// two genuine outputs has two outputs, so the number of outputs does not tell the observer
    /// which of the three it is. An observer who sees fewer than two outputs learns that the bundle
    /// has at most that many genuine outputs.
    ///
    /// If the bundle type requires a bundle ([`BundleType::Transactional::bundle_required`]) and
    /// the caller adds no spend, the bundle has `min_spends` spends, and at least 1. Each of these
    /// spends is a dummy. The bundle needs an anchor that is valid on chain.
    ///
    /// Each minimum is at most 255. A builder therefore creates at most 255 dummy spends and at most
    /// 255 dummy outputs, and a caller that computes a fee adds at most these numbers to the numbers
    /// of genuine spends and outputs.
    pub const fn new(min_spends: u8, min_outputs: u8) -> Self {
        Padding {
            min_spends,
            min_outputs,
        }
    }

    /// The minimum number of spends.
    pub const fn min_spends(&self) -> u8 {
        self.min_spends
    }

    /// The minimum number of outputs.
    pub const fn min_outputs(&self) -> u8 {
        self.min_outputs
    }
}

impl Default for Padding {
    /// Returns [`Padding::DEFAULT`].
    fn default() -> Self {
        Padding::DEFAULT
    }
}

#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    AnchorMismatch,
    BindingSig,
    /// A signature is valid for more than one input. This should never happen if `alpha`
    /// is sampled correctly, and indicates a critical failure in randomness generation.
    DuplicateSignature,
    InvalidAddress,
    InvalidAmount,
    /// External signature is not valid.
    InvalidExternalSignature,
    /// A bundle could not be built because required signatures were missing.
    MissingSignatures,
    /// The number of per-spend sighashes did not match the number of spends in the bundle.
    MismatchedSighashCount {
        /// The number of spends in the bundle.
        expected: usize,
        /// The number of per-spend sighashes provided.
        actual: usize,
    },
    /// A required spending key was not provided.
    MissingSpendingKey,
    /// [`Builder::build_for_pczt`] requires [`Zip212Enforcement::On`].
    PcztRequiresZip212,
    /// The bundle's anchor is deferred to proving time: spends must be added without a
    /// witness ([`Builder::add_spend_unwitnessed`]), and the bundle can only be built for
    /// a PCZT ([`Builder::build_for_pczt`]).
    AnchorDeferred,
    /// The bundle's anchor is fixed at build time, so a spend must carry its witness
    /// ([`Builder::add_spend`]).
    WitnessRequired,
    /// The note's position lies beyond the note commitment tree, which holds
    /// 2^[`NOTE_COMMITMENT_TREE_DEPTH`] leaves.
    PositionOutOfRange,
    SpendProof,
    /// The bundle being constructed violated the construction rules for the requested bundle type.
    BundleTypeNotSatisfiable,
    /// The wrong spending key was provided.
    WrongSpendingKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::AnchorMismatch => {
                write!(f, "Anchor mismatch (anchors for all spends must be equal)")
            }
            Error::BindingSig => write!(f, "Failed to create bindingSig"),
            Error::DuplicateSignature => write!(f, "Signature valid for more than one input"),
            Error::InvalidAddress => write!(f, "Invalid address"),
            Error::InvalidAmount => write!(f, "Invalid amount"),
            Error::InvalidExternalSignature => write!(f, "External signature was invalid"),
            Error::MissingSignatures => write!(f, "Required signatures were missing during build"),
            Error::MismatchedSighashCount { expected, actual } => write!(
                f,
                "Expected {expected} per-spend sighashes, but {actual} were provided"
            ),
            Error::MissingSpendingKey => write!(f, "A required spending key was not provided"),
            Error::PcztRequiresZip212 => {
                write!(f, "PCZTs require that ZIP 212 is enforced for outputs")
            }
            Error::AnchorDeferred => write!(
                f,
                "The bundle's anchor is deferred to proving time, so it requires unwitnessed spends and a PCZT build"
            ),
            Error::WitnessRequired => write!(
                f,
                "The bundle's anchor is fixed, so spends must carry their Merkle witness"
            ),
            Error::PositionOutOfRange => {
                write!(f, "The note's position lies beyond the note commitment tree")
            }
            Error::SpendProof => write!(f, "Failed to create Sapling spend proof"),
            Error::BundleTypeNotSatisfiable => {
                f.write_str("Bundle structure did not conform to requested bundle type.")
            }
            Error::WrongSpendingKey => write!(f, "The wrong spending key was provided"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// Whether `witness` roots `note` to `anchor`. This always holds for a zero-valued note, such as
/// that of a dummy spend, because the Spend circuit does not constrain its anchor.
fn is_valid_witness(note: &Note, witness: &MerklePath, anchor: &Anchor) -> bool {
    note.value() == NoteValue::ZERO
        || &Anchor::from(witness.root(Node::from_cmu(&note.cmu()))) == anchor
}

/// A struct containing the information necessary to add a spend to a bundle.
#[derive(Debug, Clone)]
pub struct SpendInfo {
    fvk: FullViewingKey,
    note: Note,
    position: Position,
    witness: Option<MerklePath>,
    dummy_expsk: Option<ExpandedSpendingKey>,
}

impl SpendInfo {
    /// Constructs a [`SpendInfo`] from its constituent parts.
    pub fn new(fvk: FullViewingKey, note: Note, merkle_path: MerklePath) -> Self {
        Self {
            fvk,
            note,
            position: merkle_path.position(),
            witness: Some(merkle_path),
            dummy_expsk: None,
        }
    }

    /// Constructs a spend whose Merkle witness is deferred to proving time ([ZIP 374]):
    /// it carries the note's `position`, which its nullifier commits to, but no witness,
    /// so it may only be added to a bundle whose anchor is deferred (see
    /// [`Builder::new_with_anchor_deferred`]).
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    fn unwitnessed(fvk: FullViewingKey, note: Note, position: Position) -> Self {
        Self {
            fvk,
            note,
            position,
            witness: None,
            dummy_expsk: None,
        }
    }

    /// Returns the value of the note to be spent.
    pub fn value(&self) -> NoteValue {
        self.note.value()
    }

    /// Defined in [Zcash Protocol Spec § 4.8.2: Dummy Notes (Sapling)][saplingdummynotes].
    ///
    /// [saplingdummynotes]: https://zips.z.cash/protocol/protocol.pdf#saplingdummynotes
    fn dummy<R: Rng>(mut rng: R) -> Self {
        let (sk, _, note) = Note::dummy(&mut rng);
        let merkle_path = MerklePath::from_parts(
            iter::repeat_with(|| Node::from_scalar(jubjub::Base::random(&mut rng)))
                .take(NOTE_COMMITMENT_TREE_DEPTH.into())
                .collect(),
            Position::from(0),
        )
        .expect("The path length corresponds to the length of the generated vector.");

        SpendInfo {
            fvk: FullViewingKey::from_expanded_spending_key(&sk),
            note,
            position: merkle_path.position(),
            witness: Some(merkle_path),
            dummy_expsk: Some(sk),
        }
    }

    /// Whether this spend's witness is valid for `anchor`, as [`is_valid_witness`] defines it. A
    /// spend whose witness is deferred always matches: its consistency with the anchor is checked
    /// once both are installed.
    fn has_matching_anchor(&self, anchor: &Anchor) -> bool {
        match &self.witness {
            None => true,
            Some(witness) => is_valid_witness(&self.note, witness, anchor),
        }
    }

    fn prepare<R: Rng>(self, rng: R) -> PreparedSpendInfo {
        PreparedSpendInfo {
            fvk: self.fvk,
            note: self.note,
            position: self.position,
            witness: self.witness,
            rcv: ValueCommitTrapdoor::random(rng),
            dummy_expsk: self.dummy_expsk,
        }
    }
}

#[derive(Debug, Clone)]
struct PreparedSpendInfo {
    fvk: FullViewingKey,
    note: Note,
    position: Position,
    witness: Option<MerklePath>,
    rcv: ValueCommitTrapdoor,
    dummy_expsk: Option<ExpandedSpendingKey>,
}

impl PreparedSpendInfo {
    fn build_inner<R: Rng>(
        &self,
        mut rng: R,
    ) -> (
        ValueCommitment,
        Nullifier,
        redjubjub::VerificationKey<SpendAuth>,
        jubjub::Scalar,
    ) {
        // Construct the value commitment.
        let alpha = jubjub::Fr::random(&mut rng);
        let cv = ValueCommitment::derive(self.note.value(), self.rcv.clone());

        let ak = self.fvk.vk.ak().clone();

        // This is the result of the re-randomization, we compute it for the caller
        let rk = ak.randomize(&alpha);

        let nullifier = self.note.nf(self.fvk.vk.nk(), u64::from(self.position));

        (cv, nullifier, rk, alpha)
    }

    /// Builds the spend against `anchor`, the anchor of its bundle.
    ///
    /// Returns [`Error::AnchorMismatch`] if the witness is not valid for `anchor`, as
    /// [`is_valid_witness`] defines it. The witness of a dummy spend is random, but its note is
    /// zero-valued, so it is valid for any anchor.
    #[cfg(feature = "circuit")]
    fn build<Pr: SpendProver, R: Rng>(
        self,
        proof_generation_key: Option<ProofGenerationKey>,
        anchor: Anchor,
        rng: R,
    ) -> Result<SpendDescription<InProgress<Unproven, Unsigned>>, Error> {
        let proof_generation_key = match (proof_generation_key, self.dummy_expsk.as_ref()) {
            (Some(proof_generation_key), None) => Ok(proof_generation_key),
            (None, Some(expsk)) => Ok(expsk.proof_generation_key()),
            (Some(_), Some(_)) => Err(Error::WrongSpendingKey),
            (None, None) => Err(Error::MissingSpendingKey),
        }?;
        if proof_generation_key.to_viewing_key() != self.fvk.vk {
            return Err(Error::WrongSpendingKey);
        }

        let merkle_path = self.witness.clone().ok_or(Error::AnchorDeferred)?;
        if !is_valid_witness(&self.note, &merkle_path, &anchor) {
            return Err(Error::AnchorMismatch);
        }
        let (cv, nullifier, rk, alpha) = self.build_inner(rng);

        let anchor = anchor.inner();
        let ak = self.fvk.vk.ak().clone();

        let zkproof = Pr::prepare_circuit(
            proof_generation_key,
            *self.note.recipient().diversifier(),
            *self.note.rseed(),
            self.note.value(),
            alpha,
            self.rcv,
            anchor,
            merkle_path,
        )
        .ok_or(Error::SpendProof)?;

        Ok(SpendDescription::from_parts(
            cv,
            anchor,
            nullifier,
            rk,
            zkproof,
            SigningMetadata {
                dummy_ask: self.dummy_expsk.map(|expsk| expsk.ask().clone()),
                parts: SigningParts { ak, alpha },
            },
        ))
    }

    fn into_pczt<R: Rng>(self, rng: R) -> crate::pczt::Spend {
        let (cv, nullifier, rk, alpha) = self.build_inner(rng);

        crate::pczt::Spend {
            cv,
            nullifier,
            rk,
            zkproof: None,
            spend_auth_sig: None,
            recipient: Some(self.note.recipient()),
            value: Some(self.note.value()),
            rseed: Some(*self.note.rseed()),
            rcv: Some(self.rcv),
            proof_generation_key: self
                .dummy_expsk
                .as_ref()
                .map(|expsk| expsk.proof_generation_key()),
            position: Some(self.position),
            witness: self.witness,
            alpha: Some(alpha),
            zip32_derivation: None,
            dummy_ask: self.dummy_expsk.map(|expsk| expsk.ask().clone()),
            proprietary: BTreeMap::new(),
        }
    }
}

/// A struct containing the information required in order to construct a
/// Sapling output to a transaction.
#[derive(Clone)]
pub struct OutputInfo {
    /// `None` represents the `ovk = ⊥` case.
    ovk: Option<OutgoingViewingKey>,
    to: PaymentAddress,
    value: NoteValue,
    memo: [u8; 512],
}

impl OutputInfo {
    /// Constructs a new [`OutputInfo`] from its constituent parts.
    pub fn new(
        ovk: Option<OutgoingViewingKey>,
        to: PaymentAddress,
        value: NoteValue,
        memo: [u8; 512],
    ) -> Self {
        Self {
            ovk,
            to,
            value,
            memo,
        }
    }

    /// Returns the recipient of the new output.
    pub fn recipient(&self) -> PaymentAddress {
        self.to
    }

    /// Returns the value of the output.
    pub fn value(&self) -> NoteValue {
        self.value
    }

    /// Constructs a new dummy Sapling output.
    pub fn dummy<R: Rng>(mut rng: &mut R) -> Self {
        // This is a dummy output
        let dummy_to = {
            let mut diversifier = Diversifier([0; 11]);
            loop {
                rng.fill_bytes(&mut diversifier.0);
                let dummy_ivk = SaplingIvk::random(&mut rng);
                if let Some(addr) = dummy_ivk.to_payment_address(diversifier) {
                    break addr;
                }
            }
        };

        Self::new(None, dummy_to, NoteValue::ZERO, [0u8; 512])
    }

    fn prepare<R: Rng>(
        self,
        rng: &mut R,
        zip212_enforcement: Zip212Enforcement,
    ) -> PreparedOutputInfo {
        let rseed = generate_random_rseed_internal(zip212_enforcement, rng);

        let note = Note::from_parts(self.to, self.value, rseed);

        PreparedOutputInfo {
            ovk: self.ovk,
            note,
            memo: self.memo,
            rcv: ValueCommitTrapdoor::random(rng),
        }
    }
}

struct PreparedOutputInfo {
    /// `None` represents the `ovk = ⊥` case.
    ovk: Option<OutgoingViewingKey>,
    note: Note,
    memo: [u8; 512],
    rcv: ValueCommitTrapdoor,
}

impl PreparedOutputInfo {
    fn build_inner<P, R: Rng>(
        &self,
        zkproof: impl FnOnce(&EphemeralSecretKey) -> P,
        rng: &mut R,
    ) -> (
        ValueCommitment,
        ExtractedNoteCommitment,
        EphemeralKeyBytes,
        [u8; 580],
        [u8; 80],
        P,
    ) {
        let encryptor = sapling_note_encryption::<R>(self.ovk, self.note.clone(), self.memo, rng);

        // Construct the value commitment.
        let cv = ValueCommitment::derive(self.note.value(), self.rcv.clone());

        let zkproof = zkproof(encryptor.esk());

        let cmu = self.note.cmu();

        let enc_ciphertext = encryptor.encrypt_note_plaintext().0;
        let out_ciphertext = encryptor.encrypt_outgoing_plaintext(&cv, &cmu, rng);

        let epk = encryptor.epk();

        (
            cv,
            cmu,
            epk.to_bytes(),
            enc_ciphertext,
            out_ciphertext,
            zkproof,
        )
    }

    #[cfg(feature = "circuit")]
    fn build<Pr: OutputProver, R: Rng>(self, rng: &mut R) -> OutputDescription<circuit::Output> {
        let (cv, cmu, ephemeral_key, enc_ciphertext, out_ciphertext, zkproof) = self.build_inner(
            |esk| {
                Pr::prepare_circuit(
                    esk,
                    self.note.recipient(),
                    self.note.rcm(),
                    self.note.value(),
                    self.rcv.clone(),
                )
            },
            rng,
        );

        OutputDescription::from_parts(
            cv,
            cmu,
            ephemeral_key,
            enc_ciphertext,
            out_ciphertext,
            zkproof,
        )
    }

    fn into_pczt<R: Rng>(self, rng: &mut R) -> crate::pczt::Output {
        let (cv, cmu, ephemeral_key, enc_ciphertext, out_ciphertext, _) =
            self.build_inner(|_| (), rng);

        let rseed = match self.note.rseed() {
            crate::Rseed::BeforeZip212(_) => {
                panic!("Builder::build_for_pczt should prevent pre-ZIP 212 outputs")
            }
            crate::Rseed::AfterZip212(rseed) => Some(*rseed),
        };

        crate::pczt::Output {
            cv,
            cmu,
            ephemeral_key,
            enc_ciphertext,
            out_ciphertext,
            zkproof: None,
            recipient: Some(self.note.recipient()),
            value: Some(self.note.value()),
            rseed,
            rcv: Some(self.rcv),
            // TODO: Save this?
            ock: None,
            zip32_derivation: None,
            user_address: None,
            proprietary: BTreeMap::new(),
        }
    }
}

/// Metadata about a transaction created by a [`Builder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaplingMetadata {
    spend_indices: Vec<usize>,
    output_indices: Vec<usize>,
}

impl SaplingMetadata {
    pub fn empty() -> Self {
        SaplingMetadata {
            spend_indices: vec![],
            output_indices: vec![],
        }
    }

    /// Returns the index within the transaction of the [`SpendDescription`] corresponding
    /// to the `n`-th call to [`Builder::add_spend`].
    ///
    /// Note positions are randomized when building transactions for indistinguishability.
    /// This means that the transaction consumer cannot assume that e.g. the first spend
    /// they added (via the first call to [`Builder::add_spend`]) is the first
    /// [`SpendDescription`] in the transaction.
    pub fn spend_index(&self, n: usize) -> Option<usize> {
        self.spend_indices.get(n).copied()
    }

    /// Returns the index within the transaction of the [`OutputDescription`] corresponding
    /// to the `n`-th call to [`Builder::add_output`].
    ///
    /// Note positions are randomized when building transactions for indistinguishability.
    /// This means that the transaction consumer cannot assume that e.g. the first output
    /// they added (via the first call to [`Builder::add_output`]) is the first
    /// [`OutputDescription`] in the transaction.
    pub fn output_index(&self, n: usize) -> Option<usize> {
        self.output_indices.get(n).copied()
    }
}

/// The anchor of the bundle a [`Builder`] constructs.
#[derive(Clone, Copy, Debug)]
enum BuilderAnchor {
    /// Fixed at build time: every spend's witness must root to it.
    Fixed(Anchor),
    /// Deferred to proving time ([ZIP 374]): spends carry no witness, and the anchor and
    /// witnesses are installed through the PCZT Updater role.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    Deferred,
}

/// A mutable builder type for constructing Sapling bundles.
pub struct Builder {
    /// The value of `spends` minus the value of `outputs`. Every method that changes it checks
    /// that it fits `i64`.
    value_balance: ValueSum,
    spends: Vec<SpendInfo>,
    outputs: Vec<OutputInfo>,
    zip212_enforcement: Zip212Enforcement,
    bundle_type: BundleType,
    anchor: BuilderAnchor,
}

impl Builder {
    pub fn new(
        zip212_enforcement: Zip212Enforcement,
        bundle_type: BundleType,
        anchor: Anchor,
    ) -> Self {
        Builder {
            value_balance: ValueSum::zero(),
            spends: vec![],
            outputs: vec![],
            zip212_enforcement,
            bundle_type,
            anchor: BuilderAnchor::Fixed(anchor),
        }
    }

    /// Constructs a new empty builder whose bundle anchor, and with it every spend's Merkle
    /// witness, is deferred to proving time, per [ZIP 374].
    ///
    /// Spends are added without witnesses through [`Self::add_spend_unwitnessed`], and only
    /// [`Self::build_for_pczt`] can build the bundle: its PCZT carries the empty-tree root
    /// as a placeholder anchor and reports the deferral
    /// ([`crate::pczt::Bundle::anchor_deferred`]), and the real anchor and witnesses are
    /// installed through the PCZT Updater role after signing and before proving.
    ///
    /// Deferral is sound only for a transaction format whose txid digest excludes the
    /// Sapling anchor (the V6 format), since a signature otherwise commits to it; the
    /// caller is responsible for building the bundle into such a transaction.
    ///
    /// [ZIP 374]: https://zips.z.cash/zip-0374
    pub fn new_with_anchor_deferred(
        zip212_enforcement: Zip212Enforcement,
        bundle_type: BundleType,
    ) -> Self {
        Builder {
            anchor: BuilderAnchor::Deferred,
            ..Self::new(zip212_enforcement, bundle_type, Anchor::empty_tree())
        }
    }

    /// Pads the bundle to the minimum numbers of spends and outputs of `padding`, which replaces
    /// the padding of the bundle type that the caller gave to [`Self::new`] or
    /// [`Self::new_with_anchor_deferred`].
    ///
    /// The bundle is empty if the caller adds no spends and no outputs, and the bundle type does not
    /// require a bundle ([`BundleType::Transactional::bundle_required`]). Any other bundle has these
    /// numbers of spends and outputs, dummies included:
    ///
    /// - The number of spends is the greatest of the number of spends that the caller adds, the
    ///   minimum number of spends of `padding`, and 1 if the bundle type requires a bundle.
    /// - The number of outputs is the greater of the number of outputs that the caller adds and the
    ///   minimum number of outputs of `padding`. If both are 0, the bundle has spends and no
    ///   outputs.
    ///
    /// The Prover proves a dummy spend against the anchor of the bundle, as it proves a genuine
    /// spend. A caller therefore needs an anchor that is valid on chain for every bundle that has a
    /// spend, even if the only spends are dummies.
    ///
    /// Returns [`Error::BundleTypeNotSatisfiable`] for a coinbase bundle, which is never padded.
    pub fn with_padding(self, padding: Padding) -> Result<Self, Error> {
        match self.bundle_type {
            BundleType::Transactional {
                bundle_required, ..
            } => Ok(Builder {
                bundle_type: BundleType::Transactional {
                    bundle_required,
                    padding,
                },
                ..self
            }),
            BundleType::Coinbase => Err(Error::BundleTypeNotSatisfiable),
        }
    }

    /// The numbers of spends and of outputs, in that order, that the built bundle will have,
    /// dummies included.
    ///
    /// Returns [`Error::BundleTypeNotSatisfiable`] if the bundle type does not allow the spends
    /// and outputs added so far.
    pub fn bundle_counts(&self) -> Result<(usize, usize), Error> {
        self.bundle_type
            .bundle_counts(self.spends.len(), self.outputs.len())
    }

    /// The anchor the built bundle carries: the fixed anchor, or the empty-tree root as a
    /// placeholder for a deferred one.
    fn bundle_anchor(&self) -> Anchor {
        match self.anchor {
            BuilderAnchor::Fixed(anchor) => anchor,
            BuilderAnchor::Deferred => Anchor::empty_tree(),
        }
    }

    /// Returns the list of Sapling inputs that have been added to the builder.
    pub fn inputs(&self) -> &[SpendInfo] {
        &self.spends
    }

    /// Returns the Sapling outputs that have been added to the builder.
    pub fn outputs(&self) -> &[OutputInfo] {
        &self.outputs
    }

    /// Returns the net value represented by the spends and outputs added to this builder: the
    /// value of the spends minus the value of the outputs.
    ///
    /// Returns [`Error::InvalidAmount`] if the conversion of the net value to `V` fails. The net
    /// value always fits `i64`.
    pub fn try_value_balance<V: TryFrom<i64>>(&self) -> Result<V, Error> {
        self.value_balance
            .try_into()
            .map_err(|_| ())
            .and_then(|vb| V::try_from(vb).map_err(|_| ()))
            .map_err(|()| Error::InvalidAmount)
    }

    /// Returns the net value represented by the spends and outputs added to this builder: the
    /// value of the spends minus the value of the outputs.
    ///
    /// The net value always fits `i64`. A caller whose `V` cannot hold every `i64` should call
    /// [`Self::try_value_balance`] instead.
    ///
    /// # Panics
    ///
    /// Panics if the conversion of the net value to `V` fails.
    pub fn value_balance<V: TryFrom<i64>>(&self) -> V {
        self.try_value_balance()
            .expect("the caller chose a type that can hold the value balance")
    }

    /// Adds a Sapling note to be spent in this transaction.
    ///
    /// Returns [`Error::BundleTypeNotSatisfiable`] for a coinbase bundle, before any other check.
    /// Returns [`Error::AnchorDeferred`] if this builder's anchor is deferred (use
    /// [`Self::add_spend_unwitnessed`]), and [`Error::AnchorMismatch`] if the root that the given
    /// Merkle path gives for the note is not the anchor of this builder. A note of the value zero
    /// passes this check with any Merkle path.
    ///
    /// After these checks, returns [`Error::InvalidAmount`] if the net value of the spends and
    /// outputs would no longer fit `i64`. A builder that returns an error is unchanged.
    pub fn add_spend(
        &mut self,
        fvk: FullViewingKey,
        note: Note,
        merkle_path: MerklePath,
    ) -> Result<(), Error> {
        self.ensure_spends_allowed()?;
        let anchor = match self.anchor {
            BuilderAnchor::Fixed(anchor) => anchor,
            BuilderAnchor::Deferred => return Err(Error::AnchorDeferred),
        };
        let spend = SpendInfo::new(fvk, note, merkle_path);

        // Consistency check: all anchors must equal the first one
        if !spend.has_matching_anchor(&anchor) {
            return Err(Error::AnchorMismatch);
        }
        self.push_spend(spend)
    }

    /// Adds a Sapling note to be spent in this transaction, WITHOUT a Merkle witness: the
    /// bundle's anchor, and with it this spend's witness, is deferred to proving time (see
    /// [`Self::new_with_anchor_deferred`]), to be installed through the PCZT Updater role.
    ///
    /// `position` is the note's position in the note commitment tree, which its nullifier
    /// commits to, so the note must already be mined. The witness-to-anchor consistency
    /// check [`Self::add_spend`] performs is left to the point where both are installed.
    ///
    /// Returns [`Error::BundleTypeNotSatisfiable`] for a coinbase bundle, before any other check.
    /// Returns [`Error::WitnessRequired`] if this builder's anchor is fixed (use
    /// [`Self::add_spend`]), and [`Error::PositionOutOfRange`] if `position` lies beyond
    /// the note commitment tree, as no witness could then be installed.
    ///
    /// After these checks, returns [`Error::InvalidAmount`] if the net value of the spends and
    /// outputs would no longer fit `i64`. A builder that returns an error is unchanged.
    pub fn add_spend_unwitnessed(
        &mut self,
        fvk: FullViewingKey,
        note: Note,
        position: Position,
    ) -> Result<(), Error> {
        self.ensure_spends_allowed()?;
        if let BuilderAnchor::Fixed(_) = self.anchor {
            return Err(Error::WitnessRequired);
        }
        if u64::from(position) >> NOTE_COMMITMENT_TREE_DEPTH != 0 {
            return Err(Error::PositionOutOfRange);
        }
        self.push_spend(SpendInfo::unwitnessed(fvk, note, position))
    }

    /// Refuses a spend on a coinbase bundle, before any check that depends on the spend.
    fn ensure_spends_allowed(&self) -> Result<(), Error> {
        match self.bundle_type {
            BundleType::Coinbase => Err(Error::BundleTypeNotSatisfiable),
            BundleType::Transactional { .. } => Ok(()),
        }
    }

    /// Adds `spend` to the bundle, if the value balance stays in range.
    fn push_spend(&mut self, spend: SpendInfo) -> Result<(), Error> {
        let value_balance = (self.value_balance + spend.value()).ok_or(Error::InvalidAmount)?;
        i64::try_from(value_balance).map_err(|_| Error::InvalidAmount)?;

        self.value_balance = value_balance;
        self.spends.push(spend);

        Ok(())
    }

    /// Adds a Sapling address to send funds to.
    ///
    /// Returns [`Error::InvalidAmount`] if the net value of the spends and outputs would no
    /// longer fit `i64`. A builder that returns an error is unchanged.
    pub fn add_output(
        &mut self,
        ovk: Option<OutgoingViewingKey>,
        to: PaymentAddress,
        value: NoteValue,
        memo: [u8; 512],
    ) -> Result<(), Error> {
        let output = OutputInfo::new(ovk, to, value, memo);

        let value_balance = (self.value_balance - value).ok_or(Error::InvalidAddress)?;
        i64::try_from(value_balance).map_err(|_| Error::InvalidAmount)?;

        self.value_balance = value_balance;
        self.outputs.push(output);

        Ok(())
    }

    /// Constructs the Sapling bundle from the builder's accumulated state.
    ///
    /// Returns [`Error::AnchorDeferred`] if this builder's anchor is deferred: building
    /// proves the spends, which needs the real anchor and witnesses.
    #[cfg(feature = "circuit")]
    pub fn build<SP: SpendProver, OP: OutputProver, R: Rng, V: TryFrom<i64>>(
        self,
        extsks: &[ExtendedSpendingKey],
        rng: R,
    ) -> Result<Option<(UnauthorizedBundle<V>, SaplingMetadata)>, Error> {
        let anchor = match self.anchor {
            BuilderAnchor::Fixed(anchor) => anchor,
            BuilderAnchor::Deferred => return Err(Error::AnchorDeferred),
        };
        bundle::<SP, OP, _, _>(
            rng,
            self.bundle_type,
            self.zip212_enforcement,
            anchor,
            self.spends,
            self.outputs,
            extsks,
        )
    }

    /// Builds a bundle containing the given spent notes and outputs along with their
    /// metadata, for inclusion in a PCZT.
    pub fn build_for_pczt(
        self,
        rng: impl Rng,
    ) -> Result<(crate::pczt::Bundle, SaplingMetadata), Error> {
        let anchor = self.bundle_anchor();
        let anchor_deferred = matches!(self.anchor, BuilderAnchor::Deferred);
        match self.zip212_enforcement {
            Zip212Enforcement::Off | Zip212Enforcement::GracePeriod => {
                Err(Error::PcztRequiresZip212)
            }
            Zip212Enforcement::On => build_bundle(
                rng,
                self.bundle_type,
                Zip212Enforcement::On,
                anchor,
                self.spends,
                self.outputs,
                |spend_infos, output_infos, value_sum, tx_metadata, mut rng| {
                    // Create the PCZT Spends and Outputs.
                    let spends = spend_infos
                        .into_iter()
                        .map(|a| a.into_pczt(&mut rng))
                        .collect::<Vec<_>>();
                    let outputs = output_infos
                        .into_iter()
                        .map(|a| a.into_pczt(&mut rng))
                        .collect::<Vec<_>>();

                    Ok((
                        crate::pczt::Bundle {
                            spends,
                            outputs,
                            value_sum,
                            anchor,
                            anchor_deferred,
                            bsk: None,
                        },
                        tx_metadata,
                    ))
                },
            ),
        }
    }
}

/// Constructs a new Sapling transaction bundle of the given type from the specified set of spends
/// and outputs.
#[cfg(feature = "circuit")]
pub fn bundle<SP: SpendProver, OP: OutputProver, R: Rng, V: TryFrom<i64>>(
    rng: R,
    bundle_type: BundleType,
    zip212_enforcement: Zip212Enforcement,
    anchor: Anchor,
    spends: Vec<SpendInfo>,
    outputs: Vec<OutputInfo>,
    extsks: &[ExtendedSpendingKey],
) -> Result<Option<(UnauthorizedBundle<V>, SaplingMetadata)>, Error> {
    build_bundle(
        rng,
        bundle_type,
        zip212_enforcement,
        anchor,
        spends,
        outputs,
        |spend_infos, output_infos, value_balance, tx_metadata, mut rng| {
            let value_balance_i64 =
                i64::try_from(value_balance).map_err(|_| Error::InvalidAmount)?;

            // Compute the transaction binding signing key.
            let bsk = {
                let spends: TrapdoorSum = spend_infos.iter().map(|spend| &spend.rcv).sum();
                let outputs: TrapdoorSum = output_infos.iter().map(|output| &output.rcv).sum();
                (spends - outputs).into_bsk()
            };

            // Create the unauthorized Spend and Output descriptions.
            let shielded_spends = spend_infos
                .into_iter()
                .map(|a| {
                    // Look up the proof generation key for non-dummy spends.
                    let proof_generation_key = a
                        .dummy_expsk
                        .is_none()
                        .then(|| {
                            extsks.iter().find_map(|extsk| {
                                let dfvk = extsk.to_diversifiable_full_viewing_key();
                                (dfvk.fvk().to_bytes() == a.fvk.to_bytes())
                                    .then(|| extsk.expsk().proof_generation_key())
                            })
                        })
                        .flatten();
                    a.build::<SP, _>(proof_generation_key, anchor, &mut rng)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let shielded_outputs = output_infos
                .into_iter()
                .map(|a| a.build::<OP, _>(&mut rng))
                .collect::<Vec<_>>();

            // Verify that bsk and bvk are consistent.
            let bvk = {
                let spends = shielded_spends
                    .iter()
                    .map(|spend| spend.cv())
                    .sum::<CommitmentSum>();
                let outputs = shielded_outputs
                    .iter()
                    .map(|output| output.cv())
                    .sum::<CommitmentSum>();
                (spends - outputs).into_bvk(value_balance_i64)
            };
            assert_eq!(redjubjub::VerificationKey::from(&bsk), bvk);

            Ok(Bundle::from_parts(
                shielded_spends,
                shielded_outputs,
                V::try_from(value_balance_i64).map_err(|_| Error::InvalidAmount)?,
                InProgress {
                    sigs: Unsigned { bsk },
                    _proof_state: PhantomData,
                },
            )
            .map(|b| (b, tx_metadata)))
        },
    )
}

fn build_bundle<B, R: Rng>(
    mut rng: R,
    bundle_type: BundleType,
    zip212_enforcement: Zip212Enforcement,
    anchor: Anchor,
    spends: Vec<SpendInfo>,
    outputs: Vec<OutputInfo>,
    finisher: impl FnOnce(
        Vec<PreparedSpendInfo>,
        Vec<PreparedOutputInfo>,
        ValueSum,
        SaplingMetadata,
        R,
    ) -> Result<B, Error>,
) -> Result<B, Error> {
    match bundle_type {
        BundleType::Transactional { .. } => {
            for spend in &spends {
                if !spend.has_matching_anchor(&anchor) {
                    return Err(Error::AnchorMismatch);
                }
            }
        }
        BundleType::Coinbase => {
            if !spends.is_empty() {
                return Err(Error::BundleTypeNotSatisfiable);
            }
        }
    }

    let requested_spend_count = spends.len();
    let requested_output_count = outputs.len();
    let (bundle_spend_count, bundle_output_count) =
        bundle_type.bundle_counts(requested_spend_count, requested_output_count)?;
    assert!(requested_spend_count <= bundle_spend_count);
    assert!(requested_output_count <= bundle_output_count);

    // Set up the transaction metadata that will be used to record how
    // inputs and outputs are shuffled.
    let mut tx_metadata = SaplingMetadata::empty();
    tx_metadata.spend_indices.resize(spends.len(), 0);
    tx_metadata.output_indices.resize(requested_output_count, 0);

    // Create any required dummy spends and record initial spend positions
    let mut indexed_spends: Vec<_> = spends
        .into_iter()
        .chain(iter::repeat_with(|| SpendInfo::dummy(&mut rng)))
        .enumerate()
        .take(bundle_spend_count)
        .collect();

    // Create any required dummy outputs and record initial output positions
    let mut indexed_outputs: Vec<_> = outputs
        .into_iter()
        .chain(iter::repeat_with(|| OutputInfo::dummy(&mut rng)))
        .enumerate()
        .take(bundle_output_count)
        .collect();

    // Randomize order of inputs and outputs
    indexed_spends.shuffle(&mut rng);
    indexed_outputs.shuffle(&mut rng);

    // Record the transaction metadata and create prepared spends and outputs.
    let spend_infos = indexed_spends
        .into_iter()
        .enumerate()
        .map(|(i, (pos, spend))| {
            // Record the post-randomized spend location
            if pos < requested_spend_count {
                tx_metadata.spend_indices[pos] = i;
            }

            spend.prepare(&mut rng)
        })
        .collect::<Vec<_>>();
    let output_infos = indexed_outputs
        .into_iter()
        .enumerate()
        .map(|(i, (pos, output))| {
            // Record the post-randomized output location. Due to how `indexed_outputs` is
            // constructed, all non-dummy positions will be less than requested_output_count
            if pos < requested_output_count {
                tx_metadata.output_indices[pos] = i;
            }

            output.prepare(&mut rng, zip212_enforcement)
        })
        .collect::<Vec<_>>();

    // Compute the Sapling value balance of the bundle for comparison to `bvk` and `bsk`
    let input_total = spend_infos
        .iter()
        .try_fold(ValueSum::zero(), |balance, spend| {
            (balance + spend.note.value()).ok_or(Error::InvalidAmount)
        })?;
    let value_balance = output_infos
        .iter()
        .try_fold(input_total, |balance, output| {
            (balance - output.note.value()).ok_or(Error::InvalidAmount)
        })?;

    finisher(spend_infos, output_infos, value_balance, tx_metadata, rng)
}

/// Type alias for an in-progress bundle that has no proofs or signatures.
///
/// This is returned by [`Builder::build`].
#[cfg(feature = "circuit")]
pub type UnauthorizedBundle<V> = Bundle<InProgress<Unproven, Unsigned>, V>;

/// Marker trait representing bundle proofs in the process of being created.
pub trait InProgressProofs: fmt::Debug {
    /// The proof type of a Sapling spend in the process of being proven.
    type SpendProof: Clone + fmt::Debug;
    /// The proof type of a Sapling output in the process of being proven.
    type OutputProof: Clone + fmt::Debug;
}

/// Marker trait representing bundle signatures in the process of being created.
pub trait InProgressSignatures: fmt::Debug {
    /// The authorization type of a Sapling spend or output in the process of being
    /// authorized.
    type AuthSig: Clone + fmt::Debug;
}

/// Marker for a bundle in the process of being built.
#[derive(Clone, Debug)]
pub struct InProgress<P: InProgressProofs, S: InProgressSignatures> {
    sigs: S,
    _proof_state: PhantomData<P>,
}

impl<P: InProgressProofs, S: InProgressSignatures> Authorization for InProgress<P, S> {
    type Anchor = bls12_381::Scalar;
    type SpendProof = P::SpendProof;
    type OutputProof = P::OutputProof;
    type AuthSig = S::AuthSig;
}

/// Marker for a [`Bundle`] without proofs.
///
/// The [`SpendDescription`]s and [`OutputDescription`]s within the bundle contain the
/// private data needed to create proofs.
#[cfg(feature = "circuit")]
#[derive(Clone, Copy, Debug)]
pub struct Unproven;

#[cfg(feature = "circuit")]
impl InProgressProofs for Unproven {
    type SpendProof = circuit::Spend;
    type OutputProof = circuit::Output;
}

/// Marker for a [`Bundle`] with proofs.
#[derive(Clone, Copy, Debug)]
pub struct Proven;

impl InProgressProofs for Proven {
    type SpendProof = GrothProofBytes;
    type OutputProof = GrothProofBytes;
}

/// Reports on the progress made towards creating proofs for a bundle.
pub trait ProverProgress {
    /// Updates the progress instance with the number of steps completed and the total
    /// number of steps.
    fn update(&mut self, cur: u32, end: u32);
}

impl ProverProgress for () {
    fn update(&mut self, _: u32, _: u32) {}
}

#[cfg(feature = "std")]
impl<U: From<(u32, u32)>> ProverProgress for std::sync::mpsc::Sender<U> {
    fn update(&mut self, cur: u32, end: u32) {
        // If the send fails, we should ignore the error, not crash.
        self.send(U::from((cur, end))).unwrap_or(());
    }
}

impl<U: ProverProgress> ProverProgress for &mut U {
    fn update(&mut self, cur: u32, end: u32) {
        (*self).update(cur, end);
    }
}

#[cfg(feature = "circuit")]
struct CreateProofs<'a, SP: SpendProver, OP: OutputProver, R: Rng, U: ProverProgress> {
    spend_prover: &'a SP,
    output_prover: &'a OP,
    rng: R,
    progress_notifier: U,
    total_progress: u32,
    progress: u32,
}

#[cfg(feature = "circuit")]
impl<'a, SP: SpendProver, OP: OutputProver, R: Rng, U: ProverProgress>
    CreateProofs<'a, SP, OP, R, U>
{
    fn new(
        spend_prover: &'a SP,
        output_prover: &'a OP,
        rng: R,
        progress_notifier: U,
        total_progress: u32,
    ) -> Self {
        // Keep track of the total number of steps computed
        Self {
            spend_prover,
            output_prover,
            rng,
            progress_notifier,
            total_progress,
            progress: 0u32,
        }
    }

    fn update_progress(&mut self) {
        // Update progress and send a notification on the channel
        self.progress += 1;
        self.progress_notifier
            .update(self.progress, self.total_progress);
    }

    fn map_spend_proof(&mut self, spend: circuit::Spend) -> GrothProofBytes {
        let proof = self.spend_prover.create_proof(spend, &mut self.rng);
        self.update_progress();
        SP::encode_proof(proof)
    }

    fn map_output_proof(&mut self, output: circuit::Output) -> GrothProofBytes {
        let proof = self.output_prover.create_proof(output, &mut self.rng);
        self.update_progress();
        OP::encode_proof(proof)
    }

    fn map_authorization<S: InProgressSignatures>(
        &mut self,
        a: InProgress<Unproven, S>,
    ) -> InProgress<Proven, S> {
        InProgress {
            sigs: a.sigs,
            _proof_state: PhantomData,
        }
    }
}

#[cfg(feature = "circuit")]
impl<S: InProgressSignatures, V> Bundle<InProgress<Unproven, S>, V> {
    /// Creates the proofs for this bundle.
    pub fn create_proofs<SP: SpendProver, OP: OutputProver>(
        self,
        spend_prover: &SP,
        output_prover: &OP,
        rng: impl Rng,
        progress_notifier: impl ProverProgress,
    ) -> Bundle<InProgress<Proven, S>, V> {
        let total_progress =
            self.shielded_spends().len() as u32 + self.shielded_outputs().len() as u32;
        let mut cp = CreateProofs::new(
            spend_prover,
            output_prover,
            rng,
            progress_notifier,
            total_progress,
        );

        self.map_authorization(
            &mut cp,
            |cp, spend| cp.map_spend_proof(spend),
            |cp, output| cp.map_output_proof(output),
            |_cp, sig| sig,
            |cp, auth| cp.map_authorization(auth),
        )
    }
}

/// Marker for an unauthorized bundle with no signatures.
#[derive(Clone)]
pub struct Unsigned {
    bsk: redjubjub::SigningKey<Binding>,
}

impl fmt::Debug for Unsigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Unsigned").finish_non_exhaustive()
    }
}

impl InProgressSignatures for Unsigned {
    type AuthSig = SigningMetadata;
}

/// The parts needed to sign a [`SpendDescription`].
#[derive(Clone, Debug)]
pub struct SigningParts {
    /// The spend validating key for this spend description. Used to match spend
    /// authorizing keys to spend descriptions they can create signatures for.
    ak: SpendValidatingKey,
    /// The randomization needed to derive the actual signing key for this note.
    alpha: jubjub::Scalar,
}

/// Marker for a partially-authorized bundle, in the process of being signed.
#[derive(Clone, Debug)]
pub struct PartiallyAuthorized {
    binding_signature: redjubjub::Signature<Binding>,
    /// The sighash to sign each spend with, indexed by the spend's position in the
    /// bundle.
    spend_sighashes: Vec<[u8; 32]>,
}

/// Yields the per-spend sighashes in bundle order.
struct SighashCursor<'a> {
    sighashes: &'a [[u8; 32]],
    index: usize,
}

impl<'a> SighashCursor<'a> {
    fn new(sighashes: &'a [[u8; 32]]) -> Self {
        Self {
            sighashes,
            index: 0,
        }
    }

    /// Returns the sighash for the next spend in order.
    fn next(&mut self) -> [u8; 32] {
        let sighash = self.sighashes[self.index];
        self.index += 1;
        sighash
    }
}

/// Container for metadata needed to sign a Sapling input.
#[derive(Clone, Debug)]
pub struct SigningMetadata {
    /// If this action is spending a dummy note, this field holds that note's spend
    /// authorizing key.
    ///
    /// These keys are used automatically in [`Bundle<Unauthorized>::prepare`] or
    /// [`Bundle<Unauthorized>::apply_signatures`] to sign dummy spends.
    dummy_ask: Option<SpendAuthorizingKey>,
    parts: SigningParts,
}

impl InProgressSignatures for PartiallyAuthorized {
    type AuthSig = MaybeSigned;
}

/// A heisen[`Signature`] for a particular [`SpendDescription`].
///
/// [`Signature`]: redjubjub::Signature
#[derive(Clone, Debug)]
pub enum MaybeSigned {
    /// The information needed to sign this [`SpendDescription`].
    SigningParts(SigningParts),
    /// The signature for this [`SpendDescription`].
    Signature(redjubjub::Signature<SpendAuth>),
}

impl MaybeSigned {
    fn finalize(self) -> Result<redjubjub::Signature<SpendAuth>, Error> {
        match self {
            Self::Signature(sig) => Ok(sig),
            _ => Err(Error::MissingSignatures),
        }
    }
}

impl<P: InProgressProofs, V> Bundle<InProgress<P, Unsigned>, V> {
    /// Loads the sighash into this bundle, preparing it for signing.
    ///
    /// This API ensures that all signatures are created over the same sighash.
    ///
    /// Prefer [`Bundle::prepare_with_sighashes`] when the bundle requires a distinct
    /// sighash per spend, as for v7 transactions.
    pub fn prepare<R: Rng + CryptoRng>(
        self,
        rng: R,
        sighash: [u8; 32],
    ) -> Bundle<InProgress<P, PartiallyAuthorized>, V> {
        let spend_sighashes = vec![sighash; self.shielded_spends().len()];
        self.prepare_with_sighashes(rng, &spend_sighashes, sighash)
            .expect("the sighash count matches the number of spends")
    }

    /// Loads the per-spend and binding sighashes into this bundle, preparing it for
    /// signing.
    ///
    /// `spend_sighashes` must contain one sighash per spend, ordered by the spends'
    /// positions in this bundle. Dummy spends are signed immediately, each over the
    /// sighash at its own position; the binding signature is created over
    /// `binding_sighash`.
    ///
    /// Returns [`Error::MismatchedSighashCount`] if `spend_sighashes` does not contain
    /// exactly one entry per spend.
    pub fn prepare_with_sighashes<R: Rng + CryptoRng>(
        self,
        mut rng: R,
        spend_sighashes: &[[u8; 32]],
        binding_sighash: [u8; 32],
    ) -> Result<Bundle<InProgress<P, PartiallyAuthorized>, V>, Error> {
        let expected = self.shielded_spends().len();
        if spend_sighashes.len() != expected {
            return Err(Error::MismatchedSighashCount {
                expected,
                actual: spend_sighashes.len(),
            });
        }

        let mut cursor = SighashCursor::new(spend_sighashes);
        Ok(self.map_authorization(
            (&mut rng, &mut cursor),
            |_, proof| proof,
            |_, proof| proof,
            |(rng, cursor), SigningMetadata { dummy_ask, parts }| {
                let sighash = cursor.next();
                match dummy_ask {
                    None => MaybeSigned::SigningParts(parts),
                    Some(ask) => {
                        MaybeSigned::Signature(ask.randomize(&parts.alpha).sign(rng, &sighash))
                    }
                }
            },
            |(rng, _), auth: InProgress<P, Unsigned>| InProgress {
                sigs: PartiallyAuthorized {
                    binding_signature: auth.sigs.bsk.sign(rng, &binding_sighash),
                    spend_sighashes: spend_sighashes.to_vec(),
                },
                _proof_state: PhantomData,
            },
        ))
    }
}

impl<V> Bundle<InProgress<Proven, Unsigned>, V> {
    /// Applies signatures to this bundle, in order to authorize it.
    ///
    /// This is a helper method that wraps [`Bundle::prepare`], [`Bundle::sign`], and
    /// [`Bundle::finalize`].
    ///
    /// Prefer [`Bundle::apply_signatures_with_sighashes`] when the bundle requires a
    /// distinct sighash per spend, as for v7 transactions.
    pub fn apply_signatures<R: Rng + CryptoRng>(
        self,
        mut rng: R,
        sighash: [u8; 32],
        signing_keys: &[SpendAuthorizingKey],
    ) -> Result<Bundle<Authorized, V>, Error> {
        let spend_sighashes = vec![sighash; self.shielded_spends().len()];
        self.apply_signatures_with_sighashes(&mut rng, &spend_sighashes, sighash, signing_keys)
    }

    /// Applies signatures to this bundle, in order to authorize it.
    ///
    /// `spend_sighashes` must contain one sighash per spend, ordered by the spends'
    /// positions in this bundle. Each spend is signed over the sighash at its own
    /// position, and the binding signature is created over `binding_sighash`.
    ///
    /// This is a helper method that wraps [`Bundle::prepare_with_sighashes`],
    /// [`Bundle::sign`], and [`Bundle::finalize`].
    ///
    /// Returns [`Error::MismatchedSighashCount`] if `spend_sighashes` does not contain
    /// exactly one entry per spend.
    pub fn apply_signatures_with_sighashes<R: Rng + CryptoRng>(
        self,
        mut rng: R,
        spend_sighashes: &[[u8; 32]],
        binding_sighash: [u8; 32],
        signing_keys: &[SpendAuthorizingKey],
    ) -> Result<Bundle<Authorized, V>, Error> {
        let partial = self.prepare_with_sighashes(&mut rng, spend_sighashes, binding_sighash)?;
        signing_keys
            .iter()
            .fold(partial, |partial, ask| partial.sign(&mut rng, ask))
            .finalize()
    }
}

impl<P: InProgressProofs, V> Bundle<InProgress<P, PartiallyAuthorized>, V> {
    /// Signs this bundle with the given [`redjubjub::SigningKey`].
    ///
    /// This will apply signatures for all notes controlled by this spending key. Each
    /// spend is signed over the sighash at its own position in the bundle.
    pub fn sign<R: Rng + CryptoRng>(self, mut rng: R, ask: &SpendAuthorizingKey) -> Self {
        let expected_ak = ask.into();
        let spend_sighashes = self.authorization().sigs.spend_sighashes.clone();
        let mut cursor = SighashCursor::new(&spend_sighashes);
        self.map_authorization(
            (&mut rng, &mut cursor),
            |_, proof| proof,
            |_, proof| proof,
            |(rng, cursor), maybe| {
                let sighash = cursor.next();
                match maybe {
                    MaybeSigned::SigningParts(parts) if parts.ak == expected_ak => {
                        MaybeSigned::Signature(ask.randomize(&parts.alpha).sign(rng, &sighash))
                    }
                    s => s,
                }
            },
            |_, partial| partial,
        )
    }

    /// Appends externally computed [`redjubjub::Signature`]s.
    ///
    /// Each signature will be applied to the one input for which it is valid, using the
    /// sighash at that input's position in the bundle. An error will be returned if the
    /// signature is not valid for any inputs, or if it is valid for more than one input.
    pub fn append_signatures(
        self,
        signatures: &[redjubjub::Signature<SpendAuth>],
    ) -> Result<Self, Error> {
        signatures.iter().try_fold(self, Self::append_signature)
    }

    fn append_signature(self, signature: &redjubjub::Signature<SpendAuth>) -> Result<Self, Error> {
        let mut signature_valid_for = 0usize;
        let spend_sighashes = self.authorization().sigs.spend_sighashes.clone();
        let mut cursor = SighashCursor::new(&spend_sighashes);
        let bundle = self.map_authorization(
            (&mut signature_valid_for, &mut cursor),
            |_, proof| proof,
            |_, proof| proof,
            |(ctx, cursor), maybe| {
                let sighash = cursor.next();
                match maybe {
                    MaybeSigned::SigningParts(parts) => {
                        let rk = parts.ak.randomize(&parts.alpha);
                        if rk.verify(&sighash, signature).is_ok() {
                            **ctx += 1;
                            MaybeSigned::Signature(*signature)
                        } else {
                            // Signature isn't for this input.
                            MaybeSigned::SigningParts(parts)
                        }
                    }
                    s => s,
                }
            },
            |_, partial| partial,
        );
        match signature_valid_for {
            0 => Err(Error::InvalidExternalSignature),
            1 => Ok(bundle),
            _ => Err(Error::DuplicateSignature),
        }
    }
}

impl<V> Bundle<InProgress<Proven, PartiallyAuthorized>, V> {
    /// Finalizes this bundle, enabling it to be included in a transaction.
    ///
    /// Returns an error if any signatures are missing.
    pub fn finalize(self) -> Result<Bundle<Authorized, V>, Error> {
        self.try_map_authorization(
            (),
            |_, v| Ok(v),
            |_, v| Ok(v),
            |_, maybe: MaybeSigned| maybe.finalize(),
            |_, partial: InProgress<Proven, PartiallyAuthorized>| {
                Ok(Authorized {
                    binding_sig: partial.sigs.binding_signature,
                })
            },
        )
    }
}

/// Setup that the test modules of this file share.
#[cfg(test)]
mod test_setup {
    use alloc::vec::Vec;

    use incrementalmerkletree::{Hashable, Position};
    use proptest::{collection::vec, prelude::*};

    use crate::{
        keys::FullViewingKey, note::testing::arb_positive_note, note_encryption::Zip212Enforcement,
        zip32::ExtendedSpendingKey, Anchor, MerklePath, Node, Note, NOTE_COMMITMENT_TREE_DEPTH,
    };

    use super::{Builder, BundleType};

    /// The exclusive upper bound of the number of notes that [`arb_notes`] generates, and of the
    /// numbers of spends and outputs that the padding tests add or pad to.
    pub(super) const COUNT_LIMIT: usize = 6;

    /// The most that a generated note in these tests is worth: the limit of the money supply, in
    /// zatoshis. The value balance of the notes that [`arb_notes`] generates therefore stays far
    /// inside the range of `i64`.
    pub(super) const MAX_VALUE: u64 = 21_000_000 * 100_000_000;

    /// A builder whose anchor is deferred.
    pub(super) fn deferred_builder(bundle_type: BundleType) -> Builder {
        Builder::new_with_anchor_deferred(Zip212Enforcement::On, bundle_type)
    }

    pub(super) fn full_viewing_key(extsk: &ExtendedSpendingKey) -> FullViewingKey {
        extsk.to_diversifiable_full_viewing_key().fvk().clone()
    }

    /// A witness at `position` whose siblings are all empty leaves; its root is arbitrary.
    pub(super) fn arbitrary_witness(position: u64) -> MerklePath {
        MerklePath::from_parts(
            vec![Node::empty_leaf(); NOTE_COMMITMENT_TREE_DEPTH.into()],
            Position::from(position),
        )
        .unwrap()
    }

    /// The anchor that `witness` roots `note` to.
    pub(super) fn anchor_of(note: &Note, witness: &MerklePath) -> Anchor {
        Anchor::from(witness.root(Node::from_cmu(&note.cmu())))
    }

    pub(super) fn arb_notes() -> impl Strategy<Value = Vec<Note>> {
        vec(arb_positive_note(MAX_VALUE), 0..COUNT_LIMIT)
    }

    /// Adds a spend of each of `notes` with `fvk` to a builder whose anchor is deferred.
    pub(super) fn add_unwitnessed_spends(
        builder: &mut Builder,
        fvk: &FullViewingKey,
        notes: &[Note],
    ) {
        for (position, note) in (0u64..).zip(notes) {
            builder
                .add_spend_unwitnessed(fvk.clone(), note.clone(), Position::from(position))
                .unwrap();
        }
    }

    /// Adds an output like each of `notes`.
    pub(super) fn add_outputs(builder: &mut Builder, notes: &[Note]) {
        for note in notes {
            builder
                .add_output(None, note.recipient(), note.value(), [0; 512])
                .unwrap();
        }
    }
}

#[cfg(all(feature = "circuit", any(test, feature = "test-dependencies")))]
pub(crate) mod testing {
    use core::fmt;

    use proptest::collection::vec;
    use proptest::prelude::*;
    use rand::{rngs::StdRng, SeedableRng};

    use crate::{
        bundle::{Authorized, Bundle},
        note::testing::arb_positive_note,
        note_encryption::Zip212Enforcement,
        testing::arb_node,
        zip32::{testing::arb_extended_spending_key, ExtendedSpendingKey},
        Anchor, Node,
    };
    use incrementalmerkletree::{
        frontier::testing::arb_commitment_tree, witness::IncrementalWitness,
    };

    use super::{Builder, BundleType, InProgress, Proven, Unsigned};

    #[cfg(feature = "circuit")]
    use crate::prover::mock::{MockOutputProver, MockSpendProver};

    #[cfg(test)]
    use {
        super::test_setup::arbitrary_witness,
        crate::{keys::SpendAuthorizingKey, value::NoteValue, Note, Rseed},
        zip32::DiversifierIndex,
    };

    /// Builds a non-empty bundle, and proves it with the mock provers.
    pub(crate) fn prove_with_mocks<V: TryFrom<i64>>(
        builder: Builder,
        extsks: &[ExtendedSpendingKey],
        rng: &mut StdRng,
    ) -> Bundle<InProgress<Proven, Unsigned>, V> {
        let (bundle, _) = builder
            .build::<MockSpendProver, MockOutputProver, _, _>(extsks, &mut *rng)
            .unwrap()
            .unwrap();
        bundle.create_proofs(&MockSpendProver, &MockOutputProver, rng, ())
    }

    #[allow(dead_code)]
    #[cfg(feature = "circuit")]
    fn arb_bundle<V: fmt::Debug + From<i64>>(
        max_money: u64,
        zip212_enforcement: Zip212Enforcement,
    ) -> impl Strategy<Value = Bundle<Authorized, V>> {
        (1..30usize)
            .prop_flat_map(move |n_notes| {
                (
                    arb_extended_spending_key(),
                    vec(arb_positive_note(max_money / 10000), n_notes),
                    vec(
                        arb_commitment_tree::<_, _, 32>(n_notes, arb_node()).prop_map(|t| {
                            IncrementalWitness::from_tree(t)
                                .expect("valid encoding of an incremental witness")
                                .path()
                                .unwrap()
                        }),
                        n_notes,
                    ),
                    prop::array::uniform32(any::<u8>()),
                    prop::array::uniform32(any::<u8>()),
                )
            })
            .prop_map(
                move |(extsk, spendable_notes, commitment_trees, rng_seed, fake_sighash_bytes)| {
                    let dfvk = extsk.to_diversifiable_full_viewing_key();
                    let anchor = spendable_notes
                        .first()
                        .zip(commitment_trees.first())
                        .map_or_else(Anchor::empty_tree, |(note, tree)| {
                            let node = Node::from_cmu(&note.cmu());
                            Anchor::from(tree.root(node))
                        });
                    let mut builder = Builder::new(zip212_enforcement, BundleType::DEFAULT, anchor);
                    let mut rng = StdRng::from_seed(rng_seed);

                    for (note, path) in spendable_notes
                        .into_iter()
                        .zip(commitment_trees.into_iter())
                    {
                        builder.add_spend(dfvk.fvk().clone(), note, path).unwrap();
                    }

                    prove_with_mocks(builder, core::slice::from_ref(&extsk), &mut rng)
                        .apply_signatures(
                            &mut rng,
                            fake_sighash_bytes,
                            &[extsk.expsk().ask().clone()],
                        )
                        .unwrap()
                },
            )
    }

    /// Builds a proven bundle with two spends of zero-valued notes, both controlled by
    /// the returned spend authorizing key.
    #[cfg(test)]
    pub(crate) fn proven_two_spend_bundle() -> (
        Bundle<InProgress<Proven, Unsigned>, i64>,
        SpendAuthorizingKey,
    ) {
        let extsk = ExtendedSpendingKey::master(&[]).unwrap();
        let ask = extsk.expsk().ask().clone();
        (
            proven_two_spend_bundle_with_keys(&[extsk.clone(), extsk]),
            ask,
        )
    }

    #[cfg(test)]
    pub(crate) fn proven_two_spend_bundle_with_keys(
        extsks: &[ExtendedSpendingKey; 2],
    ) -> Bundle<InProgress<Proven, Unsigned>, i64> {
        let mut rng = StdRng::seed_from_u64(0);
        prove_with_mocks(two_spend_builder(extsks), extsks, &mut rng)
    }

    /// A builder with two spends of zero-valued notes, each controlled by one of `extsks`.
    #[cfg(test)]
    pub(crate) fn two_spend_builder(extsks: &[ExtendedSpendingKey; 2]) -> Builder {
        let mut builder = Builder::new(
            Zip212Enforcement::On,
            BundleType::DEFAULT,
            Anchor::empty_tree(),
        );
        for (i, extsk) in extsks.iter().enumerate() {
            let dfvk = extsk.to_diversifiable_full_viewing_key();
            let i = i as u32;
            let address = dfvk.find_address(DiversifierIndex::from(i)).unwrap().1;
            let note =
                Note::from_parts(address, NoteValue::ZERO, Rseed::AfterZip212([i as u8; 32]));
            let path = arbitrary_witness(u64::from(i));
            builder.add_spend(dfvk.fvk().clone(), note, path).unwrap();
        }

        builder
    }
}

#[cfg(all(test, feature = "circuit"))]
mod tests {
    use core::marker::PhantomData;

    use alloc::vec::Vec;

    use rand::{rngs::StdRng, SeedableRng};
    use redjubjub::Binding;

    use crate::{
        bundle::{Authorized, Bundle, SpendDescription},
        prover::mock::MockSpendProver,
        zip32::ExtendedSpendingKey,
        Anchor,
    };

    use super::{
        testing::{proven_two_spend_bundle, proven_two_spend_bundle_with_keys},
        Error, InProgress, MaybeSigned, SpendInfo, Unproven, Unsigned,
    };

    /// Builds an unsigned bundle with two dummy spends.
    fn unsigned_dummy_bundle() -> Bundle<InProgress<Unproven, Unsigned>, i64> {
        let mut rng = StdRng::seed_from_u64(9);
        let bsk = redjubjub::SigningKey::<Binding>::new(&mut rng);
        let spends = (0..2)
            .map(|_| {
                SpendInfo::dummy(&mut rng)
                    .prepare(&mut rng)
                    .build::<MockSpendProver, _>(None, Anchor::empty_tree(), &mut rng)
                    .unwrap()
            })
            .collect::<Vec<SpendDescription<InProgress<Unproven, Unsigned>>>>();

        Bundle::from_parts(
            spends,
            vec![],
            0,
            InProgress {
                sigs: Unsigned { bsk },
                _proof_state: PhantomData,
            },
        )
        .unwrap()
    }

    fn spent_sighash<P: super::InProgressProofs>(
        bundle: &Bundle<InProgress<P, super::PartiallyAuthorized>, i64>,
        index: usize,
    ) -> redjubjub::Signature<redjubjub::SpendAuth> {
        match bundle.shielded_spends()[index].spend_auth_sig() {
            MaybeSigned::Signature(sig) => *sig,
            MaybeSigned::SigningParts(_) => panic!("spend {index} is not signed"),
        }
    }

    fn binding_verification_key(
        bundle: &Bundle<Authorized, i64>,
    ) -> redjubjub::VerificationKey<Binding> {
        crate::bundle::binding_verification_key(bundle)
    }

    #[test]
    fn each_spend_and_binding_use_their_own_sighash() {
        let mut rng = StdRng::seed_from_u64(1);
        let (bundle, ask) = proven_two_spend_bundle();
        let spend_sighashes = [[1; 32], [2; 32]];
        let binding_sighash = [3; 32];

        let authorized = bundle
            .apply_signatures_with_sighashes(
                &mut rng,
                &spend_sighashes,
                binding_sighash,
                core::slice::from_ref(&ask),
            )
            .unwrap();

        for (i, spend) in authorized.shielded_spends().iter().enumerate() {
            assert!(spend
                .rk()
                .verify(&spend_sighashes[i], spend.spend_auth_sig())
                .is_ok());
            assert!(spend
                .rk()
                .verify(&spend_sighashes[1 - i], spend.spend_auth_sig())
                .is_err());
        }

        let bvk = binding_verification_key(&authorized);
        assert!(bvk
            .verify(&binding_sighash, &authorized.authorization().binding_sig)
            .is_ok());
        assert!(bvk
            .verify(&spend_sighashes[0], &authorized.authorization().binding_sig)
            .is_err());
    }

    #[test]
    fn mismatched_sighash_count_is_rejected() {
        let mut rng = StdRng::seed_from_u64(2);
        let (bundle, _) = proven_two_spend_bundle();

        assert_eq!(
            bundle
                .prepare_with_sighashes(&mut rng, &[[0; 32]], [1; 32])
                .unwrap_err(),
            Error::MismatchedSighashCount {
                expected: 2,
                actual: 1,
            }
        );

        let (bundle, ask) = proven_two_spend_bundle();
        assert_eq!(
            bundle
                .apply_signatures_with_sighashes(
                    &mut rng,
                    &[[0; 32]; 3],
                    [1; 32],
                    core::slice::from_ref(&ask),
                )
                .unwrap_err(),
            Error::MismatchedSighashCount {
                expected: 2,
                actual: 3,
            }
        );
    }

    #[test]
    fn shared_sighash_signatures_use_the_shared_digest() {
        let mut rng = StdRng::seed_from_u64(3);
        let (bundle, ask) = proven_two_spend_bundle();
        let sighash = [4; 32];

        let authorized = bundle
            .apply_signatures(&mut rng, sighash, core::slice::from_ref(&ask))
            .unwrap();

        for spend in authorized.shielded_spends() {
            assert!(spend.rk().verify(&sighash, spend.spend_auth_sig()).is_ok());
        }

        let bvk = binding_verification_key(&authorized);
        assert!(bvk
            .verify(&sighash, &authorized.authorization().binding_sig)
            .is_ok());
    }

    #[test]
    fn dummy_spends_are_signed_with_their_indexed_sighash() {
        let mut rng = StdRng::seed_from_u64(4);
        let bundle = unsigned_dummy_bundle();
        let spend_sighashes = [[5; 32], [6; 32]];

        let prepared = bundle
            .prepare_with_sighashes(&mut rng, &spend_sighashes, [7; 32])
            .unwrap();

        for (i, spend) in prepared.shielded_spends().iter().enumerate() {
            let sig = spent_sighash(&prepared, i);
            assert!(spend.rk().verify(&spend_sighashes[i], &sig).is_ok());
            assert!(spend.rk().verify(&spend_sighashes[1 - i], &sig).is_err());
        }
    }

    #[test]
    fn skipped_spends_preserve_sighash_alignment() {
        let mut rng = StdRng::seed_from_u64(6);
        let extsks = [
            ExtendedSpendingKey::master(&[]).unwrap(),
            ExtendedSpendingKey::master(&[1]).unwrap(),
        ];
        let bundle = proven_two_spend_bundle_with_keys(&extsks);
        let spend_sighashes = [[11; 32], [12; 32]];
        let partial = bundle
            .prepare_with_sighashes(&mut rng, &spend_sighashes, [13; 32])
            .unwrap();

        // Builder shuffles spends, so order the keys by their spend positions.
        let asks = partial
            .shielded_spends()
            .iter()
            .map(|spend| match spend.spend_auth_sig() {
                MaybeSigned::SigningParts(parts) => extsks
                    .iter()
                    .map(|extsk| extsk.expsk().ask())
                    .find(|ask| parts.ak == (*ask).into())
                    .unwrap(),
                MaybeSigned::Signature(_) => panic!("real spend is already signed"),
            })
            .collect::<Vec<_>>();
        assert_ne!(asks[0], asks[1]);

        let first_signed = partial.clone().sign(&mut rng, asks[0]);
        assert!(matches!(
            first_signed.shielded_spends()[0].spend_auth_sig(),
            MaybeSigned::Signature(_)
        ));
        let second_signature = match first_signed.shielded_spends()[1].spend_auth_sig() {
            MaybeSigned::SigningParts(parts) => asks[1]
                .randomize(&parts.alpha)
                .sign(&mut rng, &spend_sighashes[1]),
            MaybeSigned::Signature(_) => panic!("spend belongs to a different key"),
        };

        for authorized in [
            // Skip an unsigned spend owned by another key before signing spend 1.
            partial
                .sign(&mut rng, asks[1])
                .sign(&mut rng, asks[0])
                .finalize()
                .unwrap(),
            // Skip already-signed spend 0 when signing or appending for spend 1.
            first_signed
                .clone()
                .sign(&mut rng, asks[1])
                .finalize()
                .unwrap(),
            first_signed
                .append_signatures(&[second_signature])
                .unwrap()
                .finalize()
                .unwrap(),
        ] {
            for (i, spend) in authorized.shielded_spends().iter().enumerate() {
                assert!(spend
                    .rk()
                    .verify(&spend_sighashes[i], spend.spend_auth_sig())
                    .is_ok());
                assert!(spend
                    .rk()
                    .verify(&spend_sighashes[1 - i], spend.spend_auth_sig())
                    .is_err());
            }
        }
    }

    #[test]
    fn append_signatures_verifies_each_spend_with_its_indexed_sighash() {
        let mut rng = StdRng::seed_from_u64(5);
        let (bundle, ask) = proven_two_spend_bundle();
        let spend_sighashes = [[8; 32], [9; 32]];
        let binding_sighash = [10; 32];

        let partial = bundle
            .prepare_with_sighashes(&mut rng, &spend_sighashes, binding_sighash)
            .unwrap();
        let signed = partial.clone().sign(&mut rng, &ask);
        let signature = spent_sighash(&signed, 1);

        let appended = partial.append_signatures(&[signature]).unwrap();
        assert!(matches!(
            appended.shielded_spends()[0].spend_auth_sig(),
            MaybeSigned::SigningParts(_)
        ));
        assert!(matches!(
            appended.shielded_spends()[1].spend_auth_sig(),
            MaybeSigned::Signature(_)
        ));

        // A signature created under the wrong spend's digest is rejected.
        let (bundle, _) = proven_two_spend_bundle();
        let swapped = bundle
            .prepare_with_sighashes(
                &mut rng,
                &[spend_sighashes[1], spend_sighashes[0]],
                binding_sighash,
            )
            .unwrap()
            .sign(&mut rng, &ask);
        let swapped_signature = spent_sighash(&swapped, 1);

        let (bundle, _) = proven_two_spend_bundle();
        let partial = bundle
            .prepare_with_sighashes(&mut rng, &spend_sighashes, binding_sighash)
            .unwrap();
        assert_eq!(
            partial.append_signatures(&[swapped_signature]).unwrap_err(),
            Error::InvalidExternalSignature
        );
    }
}

/// A bundle whose anchor, and every spend's witness, is deferred to proving time (ZIP 374).
#[cfg(test)]
mod deferred_anchor_tests {
    use incrementalmerkletree::{Hashable, Position};
    use rand::{rngs::StdRng, SeedableRng};
    use zip32::DiversifierIndex;

    use crate::{
        keys::FullViewingKey, note_encryption::Zip212Enforcement, value::NoteValue,
        zip32::ExtendedSpendingKey, Anchor, MerklePath, Node, Note, Rseed,
        NOTE_COMMITMENT_TREE_DEPTH,
    };

    use super::{
        test_setup::{anchor_of, arbitrary_witness, deferred_builder, full_viewing_key},
        Builder, BundleType, Error, Padding,
    };

    /// The position of the spent note in every test, away from zero so that a nullifier
    /// computed at the wrong position cannot coincide with the right one.
    const POSITION: u64 = 42;

    /// The value of the spent note in every test, nonzero so the spend is a real one.
    const VALUE: u64 = 5_000;

    fn spending_key() -> ExtendedSpendingKey {
        ExtendedSpendingKey::master(&[7; 32]).expect("a 32-byte seed is valid")
    }

    fn viewing_key() -> FullViewingKey {
        full_viewing_key(&spending_key())
    }

    fn spent_note() -> Note {
        let dfvk = spending_key().to_diversifiable_full_viewing_key();
        let address = dfvk.find_address(DiversifierIndex::from(0u32)).unwrap().1;
        Note::from_parts(
            address,
            NoteValue::from_raw(VALUE),
            Rseed::AfterZip212([3; 32]),
        )
    }

    /// A witness for the spent note at [`POSITION`]; its root is arbitrary but consistent.
    fn witness() -> MerklePath {
        arbitrary_witness(POSITION)
    }

    /// A deferred builder spending the test note without a witness, built for a PCZT, with
    /// the index of the real spend in the shuffled bundle.
    fn deferred_bundle() -> (crate::pczt::Bundle, usize) {
        let mut builder = deferred_builder(BundleType::DEFAULT);
        builder
            .add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(POSITION))
            .unwrap();
        let (bundle, meta) = builder.build_for_pczt(StdRng::seed_from_u64(1)).unwrap();
        (bundle, meta.spend_index(0).unwrap())
    }

    #[test]
    fn a_deferred_builder_refuses_witnessed_spends() {
        let mut builder = deferred_builder(BundleType::DEFAULT);
        assert_eq!(
            builder.add_spend(viewing_key(), spent_note(), witness()),
            Err(Error::AnchorDeferred)
        );
    }

    #[test]
    fn an_anchored_builder_refuses_unwitnessed_spends() {
        let mut builder = Builder::new(
            Zip212Enforcement::On,
            BundleType::DEFAULT,
            Anchor::empty_tree(),
        );
        assert_eq!(
            builder.add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(POSITION)),
            Err(Error::WitnessRequired)
        );
    }

    #[test]
    fn a_coinbase_bundle_refuses_unwitnessed_spends() {
        let mut builder = deferred_builder(BundleType::Coinbase);
        assert_eq!(
            builder.add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(POSITION)),
            Err(Error::BundleTypeNotSatisfiable)
        );
    }

    /// A position beyond the note commitment tree is refused, as no witness could reach it.
    #[test]
    fn a_position_beyond_the_tree_is_refused() {
        let mut builder = deferred_builder(BundleType::DEFAULT);
        let last = (1u64 << NOTE_COMMITMENT_TREE_DEPTH) - 1;
        builder
            .add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(last))
            .unwrap();
        assert_eq!(
            builder.add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(last + 1)),
            Err(Error::PositionOutOfRange)
        );
    }

    /// A coinbase bundle refuses every spend with the same error, before checking the
    /// spend's witness against the anchor or the builder's deferral.
    #[test]
    fn a_coinbase_bundle_refuses_spends_before_checking_their_anchor() {
        let mut anchored = Builder::new(
            Zip212Enforcement::On,
            BundleType::Coinbase,
            Anchor::empty_tree(),
        );
        assert_eq!(
            anchored.add_spend(viewing_key(), spent_note(), witness()),
            Err(Error::BundleTypeNotSatisfiable)
        );

        let mut deferred = deferred_builder(BundleType::Coinbase);
        assert_eq!(
            deferred.add_spend(viewing_key(), spent_note(), witness()),
            Err(Error::BundleTypeNotSatisfiable)
        );
    }

    /// The PCZT carries the placeholder anchor and reports the deferral; the real spend has
    /// no witness, and its nullifier is the one its tree position determines.
    #[test]
    fn a_deferred_pczt_spend_has_its_positional_nullifier_and_no_witness() {
        let (bundle, index) = deferred_bundle();
        assert!(bundle.anchor_deferred());
        assert_eq!(bundle.anchor(), &Anchor::empty_tree());

        let spend = &bundle.spends()[index];
        assert!(spend.witness().is_none());
        assert_eq!(spend.value(), &Some(NoteValue::from_raw(VALUE)));
        assert_eq!(
            spend.nullifier(),
            &spent_note().nf(viewing_key().vk.nk(), POSITION)
        );
    }

    /// A deferred bundle's padding spend keeps its own (arbitrary) witness, as in an
    /// anchored bundle: only spends added without one lack it.
    #[test]
    fn a_deferred_bundle_keeps_its_padding_spend_witness() {
        let builder = deferred_builder(BundleType::Transactional {
            bundle_required: true,
            padding: Padding::DEFAULT,
        });
        let (bundle, _) = builder.build_for_pczt(StdRng::seed_from_u64(1)).unwrap();
        assert!(bundle.anchor_deferred());
        assert_eq!(bundle.spends().len(), 1);
        assert!(bundle.spends()[0].witness().is_some());
    }

    /// A deferred bundle has its one genuine spend and no outputs if the padding has no
    /// minimum number of outputs.
    #[test]
    fn a_deferred_bundle_can_have_a_spend_and_no_outputs() {
        let exp_counts = (1, 0);
        let bundle_type = BundleType::Transactional {
            bundle_required: false,
            padding: Padding::new(0, 0),
        };
        let mut builder = deferred_builder(bundle_type);
        builder
            .add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(POSITION))
            .unwrap();

        let type_counts = (bundle_type.num_spends(1, 0), bundle_type.num_outputs(1, 0));
        let builder_counts = builder.bundle_counts();
        let (bundle, _) = builder.build_for_pczt(StdRng::seed_from_u64(1)).unwrap();

        assert_eq!(type_counts, (Ok(exp_counts.0), Ok(exp_counts.1)));
        assert_eq!(builder_counts, Ok(exp_counts));
        assert_eq!((bundle.spends().len(), bundle.outputs().len()), exp_counts);
        assert!(bundle.spends()[0].witness().is_none());
        assert!(bundle.anchor_deferred());
    }

    /// Parsing a bundle without an anchor keeps it deferred, so a serialization round trip
    /// cannot make the Prover use the placeholder anchor.
    #[test]
    fn parsing_an_absent_anchor_keeps_the_deferral() {
        let (bundle, _) = deferred_bundle();
        let parsed = crate::pczt::Bundle::parse(
            bundle.spends,
            bundle.outputs,
            bundle.value_sum.to_raw(),
            None,
            None,
        )
        .unwrap();
        assert!(parsed.anchor_deferred());
        assert_eq!(parsed.anchor(), &Anchor::empty_tree());
    }

    /// Parsing a bundle with an anchor yields a bundle whose anchor is fixed.
    #[test]
    fn parsing_a_present_anchor_fixes_it() {
        let (bundle, _) = deferred_bundle();
        let anchor = anchor_of(&spent_note(), &witness());
        let parsed = crate::pczt::Bundle::parse(
            bundle.spends,
            bundle.outputs,
            bundle.value_sum.to_raw(),
            Some(anchor.to_bytes()),
            None,
        )
        .unwrap();
        assert!(!parsed.anchor_deferred());
        assert_eq!(parsed.anchor(), &anchor);
    }

    /// An anchored builder computes the same nullifier for the same note at the same
    /// position: deferring the witness does not change what the spend commits to.
    #[test]
    fn deferral_does_not_change_the_nullifier() {
        let path = witness();
        let anchor = anchor_of(&spent_note(), &path);
        let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, anchor);
        builder
            .add_spend(viewing_key(), spent_note(), path)
            .unwrap();
        let (anchored, meta) = builder.build_for_pczt(StdRng::seed_from_u64(1)).unwrap();
        let anchored_nullifier = anchored.spends()[meta.spend_index(0).unwrap()].nullifier();

        let (deferred, index) = deferred_bundle();
        assert_eq!(deferred.spends()[index].nullifier(), anchored_nullifier);
        assert!(!anchored.anchor_deferred());
    }

    /// A deferred spend can be signed before its anchor or witness is known, which is what
    /// deferral is for.
    #[test]
    fn a_deferred_spend_signs_before_its_anchor_is_known() {
        let (mut bundle, index) = deferred_bundle();
        let ask = spending_key().expsk().ask().clone();
        let spend = &mut bundle.spends_mut()[index];
        spend.sign([9; 32], &ask, StdRng::seed_from_u64(2)).unwrap();
        assert!(spend.spend_auth_sig().is_some());
    }

    /// The effects of a deferred bundle give its spends no anchor, rather than the
    /// placeholder; once the anchor is installed, they carry it.
    #[test]
    fn deferred_effects_have_no_anchor() {
        let (mut bundle, _) = deferred_bundle();
        let effects = bundle.extract_effects::<i64>().unwrap().unwrap();
        assert!(effects
            .shielded_spends()
            .iter()
            .all(|spend| spend.anchor().is_none()));

        let anchor = anchor_of(&spent_note(), &witness());
        bundle
            .update_with(|mut updater| updater.set_anchor(anchor))
            .unwrap();
        let effects = bundle.extract_effects::<i64>().unwrap().unwrap();
        assert!(effects
            .shielded_spends()
            .iter()
            .all(|spend| spend.anchor() == &Some(anchor.inner())));
    }

    /// Extraction reports a deferred anchor as the reason it cannot proceed.
    #[test]
    fn extraction_refuses_a_deferred_anchor() {
        use crate::pczt::TxExtractorError;

        let (bundle, _) = deferred_bundle();
        assert!(matches!(
            bundle.extract::<i64>(),
            Err(TxExtractorError::AnchorDeferred)
        ));
    }

    /// The Updater installs the real anchor and witness, clearing the deferral.
    #[test]
    fn the_updater_installs_the_anchor_and_witness() {
        let (mut bundle, index) = deferred_bundle();
        let path = witness();
        let anchor = anchor_of(&spent_note(), &path);
        bundle
            .update_with(|mut updater| {
                updater.set_anchor(anchor)?;
                updater.update_spend_with(index, |mut spend| spend.set_witness(path.clone()))
            })
            .unwrap();
        assert!(!bundle.anchor_deferred());
        assert_eq!(bundle.anchor(), &anchor);
        assert_eq!(bundle.spends()[index].witness(), &Some(path));
    }

    /// A Signer can verify a deferred spend's nullifier before its witness exists, from
    /// the position the Constructor recorded.
    #[test]
    fn a_signer_verifies_a_deferred_nullifier_from_its_position() {
        let (bundle, index) = deferred_bundle();
        let spend = &bundle.spends()[index];
        assert_eq!(spend.position(), Some(Position::from(POSITION)));
        spend.verify_nullifier(Some(&viewing_key())).unwrap();
    }

    /// The Updater refuses a witness for a position other than the one the nullifier
    /// commits to.
    #[test]
    fn the_updater_refuses_a_witness_at_another_position() {
        use crate::pczt::UpdaterError;

        let (mut bundle, index) = deferred_bundle();
        let elsewhere = MerklePath::from_parts(
            vec![Node::empty_leaf(); NOTE_COMMITMENT_TREE_DEPTH.into()],
            Position::from(POSITION + 1),
        )
        .unwrap();
        assert!(matches!(
            bundle.update_with(|mut updater| {
                updater.update_spend_with(index, |mut spend| spend.set_witness(elsewhere))
            }),
            Err(UpdaterError::MismatchedWitnessPosition)
        ));
        assert!(bundle.spends()[index].witness().is_none());
    }

    /// Parsing refuses a spend whose witness is for a position other than its own.
    #[test]
    fn parsing_refuses_a_witness_at_another_position() {
        use crate::pczt::{ParseError, Spend};

        let (bundle, index) = deferred_bundle();
        let spend = &bundle.spends()[index];
        let parse = |position: u32| {
            Spend::parse(
                spend.cv().to_bytes(),
                spend.nullifier().0,
                (*spend.rk()).into(),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(position),
                Some((
                    POSITION as u32,
                    [Node::empty_leaf().to_bytes(); NOTE_COMMITMENT_TREE_DEPTH as usize],
                )),
                None,
                None,
                None,
                Default::default(),
            )
        };
        parse(POSITION as u32).unwrap();
        assert!(matches!(
            parse(POSITION as u32 + 1),
            Err(ParseError::MismatchedWitnessPosition)
        ));
    }

    /// The Updater installs the anchor once: a second call, or a call on a bundle whose
    /// anchor was fixed at construction, is refused.
    #[test]
    fn the_updater_refuses_to_replace_a_fixed_anchor() {
        use crate::pczt::UpdaterError;

        let (mut bundle, _) = deferred_bundle();
        let anchor = anchor_of(&spent_note(), &witness());
        bundle
            .update_with(|mut updater| updater.set_anchor(anchor))
            .unwrap();
        assert!(matches!(
            bundle.update_with(|mut updater| updater.set_anchor(Anchor::empty_tree())),
            Err(UpdaterError::AnchorNotDeferred)
        ));
        assert_eq!(bundle.anchor(), &anchor);

        let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, anchor);
        builder
            .add_spend(viewing_key(), spent_note(), witness())
            .unwrap();
        let (mut anchored, _) = builder.build_for_pczt(StdRng::seed_from_u64(1)).unwrap();
        assert!(matches!(
            anchored.update_with(|mut updater| updater.set_anchor(Anchor::empty_tree())),
            Err(UpdaterError::AnchorNotDeferred)
        ));
    }

    /// The Updater refuses to install an anchor once a spend has a proof, which commits to
    /// the anchor the bundle had when it was proven.
    #[test]
    fn the_updater_refuses_an_anchor_after_proving() {
        use crate::{constants::GROTH_PROOF_SIZE, pczt::UpdaterError};

        let (mut bundle, index) = deferred_bundle();
        bundle.spends[index].zkproof = Some([0; GROTH_PROOF_SIZE]);
        assert!(matches!(
            bundle.update_with(|mut updater| updater.set_anchor(Anchor::empty_tree())),
            Err(UpdaterError::SpendAlreadyProven)
        ));
        assert!(bundle.anchor_deferred());
    }

    #[cfg(feature = "circuit")]
    #[test]
    fn the_prover_refuses_a_deferred_anchor() {
        use crate::{
            pczt::ProverError,
            prover::mock::{MockOutputProver, MockSpendProver},
        };

        let (mut bundle, _) = deferred_bundle();
        let result = bundle.create_proofs(
            &MockSpendProver,
            &MockOutputProver,
            StdRng::seed_from_u64(3),
        );
        assert!(matches!(result, Err(ProverError::AnchorDeferred)));
    }

    /// Installs `anchor`, the test witness, and the spending key's proof generation key
    /// into the real spend of a deferred bundle, then proves it.
    #[cfg(feature = "circuit")]
    fn prove_with_anchor(anchor: Anchor) -> Result<(), crate::pczt::ProverError> {
        use crate::prover::mock::{MockOutputProver, MockSpendProver};

        let (mut bundle, index) = deferred_bundle();
        bundle
            .update_with(|mut updater| {
                updater.set_anchor(anchor)?;
                updater.update_spend_with(index, |mut spend| {
                    spend.set_witness(witness())?;
                    spend.set_proof_generation_key(spending_key().expsk().proof_generation_key())
                })
            })
            .unwrap();
        bundle.create_proofs(
            &MockSpendProver,
            &MockOutputProver,
            StdRng::seed_from_u64(5),
        )
    }

    /// The Prover proves a spend whose witness roots its note to the installed anchor.
    #[cfg(feature = "circuit")]
    #[test]
    fn the_prover_accepts_a_witness_matching_the_anchor() {
        let anchor = anchor_of(&spent_note(), &witness());
        prove_with_anchor(anchor).unwrap();
    }

    /// The Prover refuses a spend whose witness does not root its note to the anchor.
    #[cfg(feature = "circuit")]
    #[test]
    fn the_prover_refuses_a_witness_for_another_anchor() {
        use crate::pczt::ProverError;

        assert!(matches!(
            prove_with_anchor(Anchor::empty_tree()),
            Err(ProverError::WitnessAnchorMismatch)
        ));
    }

    #[cfg(feature = "circuit")]
    #[test]
    fn an_in_memory_build_refuses_a_deferred_anchor() {
        use crate::prover::mock::{MockOutputProver, MockSpendProver};

        let mut builder = deferred_builder(BundleType::DEFAULT);
        builder
            .add_spend_unwitnessed(viewing_key(), spent_note(), Position::from(POSITION))
            .unwrap();
        let result = builder.build::<MockSpendProver, MockOutputProver, _, i64>(
            &[spending_key()],
            StdRng::seed_from_u64(4),
        );
        assert!(matches!(result, Err(Error::AnchorDeferred)));
    }
}

#[cfg(test)]
mod padding_tests {
    use proptest::prelude::*;
    use rand::{rngs::StdRng, SeedableRng};

    use crate::{
        keys::FullViewingKey, note_encryption::Zip212Enforcement, value::NoteValue,
        zip32::testing::arb_extended_spending_key, Anchor, Note,
    };

    use super::{
        test_setup::{
            add_outputs, add_unwitnessed_spends, arb_notes, arbitrary_witness, deferred_builder,
            full_viewing_key, COUNT_LIMIT,
        },
        Builder, BundleType, Error, Padding,
    };

    #[cfg(feature = "circuit")]
    use {
        super::{
            test_setup::{anchor_of, MAX_VALUE},
            testing::{prove_with_mocks, two_spend_builder},
            SpendInfo,
        },
        crate::{
            bundle::{Authorized, Bundle},
            circuit::{Output, OutputParameters, Spend, SpendParameters},
            note::testing::arb_positive_note,
            prover::mock::{MockOutputProver, MockSpendProver},
            testing::{arb_anchor, arb_node},
            zip32::ExtendedSpendingKey,
            BatchValidator, CommitmentTree, IncrementalWitness, MerklePath, Node, Rseed,
            SaplingVerificationContext, NOTE_COMMITMENT_TREE_DEPTH,
        },
        alloc::vec::Vec,
        bls12_381::Bls12,
        groth16::{generate_random_parameters, Proof},
        incrementalmerkletree::Position,
        proptest::collection::vec,
        std::sync::OnceLock,
    };

    /// The message that every signature in the tests with real proofs signs.
    #[cfg(feature = "circuit")]
    const SIGHASH: [u8; 32] = [1; 32];

    /// A padding whose minimum number of outputs can be below, at or above that of
    /// [`Padding::DEFAULT`].
    fn arb_padding() -> impl Strategy<Value = Padding> {
        let arb_minimum = || (0..COUNT_LIMIT).prop_map(|minimum| u8::try_from(minimum).unwrap());
        (arb_minimum(), arb_minimum())
            .prop_map(|(min_spends, min_outputs)| Padding::new(min_spends, min_outputs))
    }

    /// The counts of spends and of outputs, in that order, that a transactional bundle has if a
    /// caller adds `spends` spends and `outputs` outputs.
    fn transactional_counts(
        bundle_required: bool,
        padding: Padding,
        spends: usize,
        outputs: usize,
    ) -> (usize, usize) {
        let min_spends = usize::from(padding.min_spends());
        let min_outputs = usize::from(padding.min_outputs());
        match (bundle_required, spends, outputs) {
            (false, 0, 0) => (0, 0),
            (true, 0, _) => (min_spends.max(1), min_outputs.max(outputs)),
            _ => (min_spends.max(spends), min_outputs.max(outputs)),
        }
    }

    /// Adds a spend with `fvk` of a zero-valued note like each of `notes` to a builder whose anchor
    /// is fixed. A builder accepts any witness for a zero-valued note.
    fn add_zero_valued_spends(builder: &mut Builder, fvk: &FullViewingKey, notes: &[Note]) {
        for (position, note) in (0u64..).zip(notes) {
            let note = Note::from_parts(note.recipient(), NoteValue::ZERO, *note.rseed());
            builder
                .add_spend(fvk.clone(), note, arbitrary_witness(position))
                .unwrap();
        }
    }

    /// Parameters for both circuits. They do not come from the trusted setup, so their proofs are
    /// only valid in these tests. The tests share them, because it takes long to generate them.
    #[cfg(feature = "circuit")]
    fn test_parameters() -> &'static (SpendParameters, OutputParameters) {
        static PARAMETERS: OnceLock<(SpendParameters, OutputParameters)> = OnceLock::new();
        PARAMETERS.get_or_init(|| generate_test_parameters(&mut StdRng::seed_from_u64(0)))
    }

    #[cfg(feature = "circuit")]
    fn generate_test_parameters(rng: &mut StdRng) -> (SpendParameters, OutputParameters) {
        let spend = Spend {
            value_commitment_opening: None,
            proof_generation_key: None,
            payment_address: None,
            commitment_randomness: None,
            ar: None,
            auth_path: vec![None; NOTE_COMMITMENT_TREE_DEPTH.into()],
            anchor: None,
        };
        let output = Output {
            value_commitment_opening: None,
            payment_address: None,
            commitment_randomness: None,
            esk: None,
        };
        let spend_params = generate_random_parameters::<Bls12, _, _>(spend, rng).unwrap();
        let output_params = generate_random_parameters::<Bls12, _, _>(output, rng).unwrap();
        (
            SpendParameters(spend_params),
            OutputParameters(output_params),
        )
    }

    /// The proofs and signatures of a genuine spend and of the dummies next to it verify against
    /// the one anchor that a transaction encodes.
    #[cfg(feature = "circuit")]
    #[test]
    fn a_padded_bundle_verifies_against_its_anchor() {
        const SPENDS: u8 = 2;
        const OUTPUTS: u8 = 2;

        let mut rng = StdRng::seed_from_u64(0);
        let (spend_params, output_params) = test_parameters();
        let extsk = ExtendedSpendingKey::master(&[7; 32]).unwrap();
        let ask = extsk.expsk().ask().clone();
        let (_, recipient) = extsk.default_address();
        let value = NoteValue::from_raw(5_000);
        let note = Note::from_parts(recipient, value, Rseed::AfterZip212([3; 32]));
        let witness = arbitrary_witness(42);
        let anchor = anchor_of(&note, &witness);
        let mut builder = Builder::new(Zip212Enforcement::On, BundleType::DEFAULT, anchor)
            .with_padding(Padding::new(SPENDS, OUTPUTS))
            .unwrap();
        builder
            .add_spend(full_viewing_key(&extsk), note, witness)
            .unwrap();

        let (unproven, _) = builder
            .build::<SpendParameters, OutputParameters, _, i64>(&[extsk], &mut rng)
            .unwrap()
            .unwrap();
        let bundle = unproven
            .create_proofs(spend_params, output_params, &mut rng, ())
            .apply_signatures(&mut rng, SIGHASH, &[ask])
            .unwrap();
        // A transaction from v5 on encodes one anchor, and not the anchor of each spend, so this
        // is the bundle that a node verifies.
        let received: Bundle<Authorized, _> = bundle.map_authorization_with_anchor(
            (),
            |_, _| anchor.inner(),
            |_, proof| proof,
            |_, proof| proof,
            |_, signature| signature,
            |_, authorization| authorization,
        );

        assert_eq!(received.shielded_spends().len(), usize::from(SPENDS));
        assert_eq!(received.shielded_outputs().len(), usize::from(OUTPUTS));
        let mut validator = BatchValidator::new();
        assert!(validator.check_bundle(received, SIGHASH));
        assert!(validator.validate(
            &spend_params.verifying_key(),
            &output_params.verifying_key(),
            &mut rng,
        ));
    }

    /// A bundle without genuine outputs, and with a padding that has no minimum number of outputs.
    #[cfg(feature = "circuit")]
    struct NoOutputsCase {
        /// The values of the notes that the bundle spends.
        spent: &'static [u64],
        bundle_required: bool,
        min_spends: u8,
        /// The number of spends of the bundle, dummies included.
        exp_spends: usize,
    }

    #[cfg(feature = "circuit")]
    const NO_OUTPUTS_CASES: [NoOutputsCase; 5] = [
        NoOutputsCase {
            spent: &[5_000],
            bundle_required: false,
            min_spends: 0,
            exp_spends: 1,
        },
        NoOutputsCase {
            spent: &[5_000, 70_000],
            bundle_required: false,
            min_spends: 0,
            exp_spends: 2,
        },
        NoOutputsCase {
            spent: &[5_000, 70_000, 900_000],
            bundle_required: false,
            min_spends: 0,
            exp_spends: 3,
        },
        // The minimum number of spends still adds dummy spends.
        NoOutputsCase {
            spent: &[5_000],
            bundle_required: false,
            min_spends: 3,
            exp_spends: 3,
        },
        // A required bundle without genuine spends has one dummy spend.
        NoOutputsCase {
            spent: &[],
            bundle_required: true,
            min_spends: 0,
            exp_spends: 1,
        },
    ];

    #[cfg(feature = "circuit")]
    impl NoOutputsCase {
        /// The value of the spent notes, all of which leaves the Sapling pool.
        fn exp_value_balance(&self) -> i64 {
            i64::try_from(self.spent.iter().sum::<u64>()).unwrap()
        }

        /// A builder with one spend by `extsk` for each spent note, and the anchor that all of the
        /// spends share. The note commitment tree also has a note that the bundle does not spend,
        /// so the anchor is never that of an empty tree.
        fn builder(&self, extsk: &ExtendedSpendingKey) -> (Builder, Anchor) {
            let (_, recipient) = extsk.default_address();
            let unspent = Note::from_parts(
                recipient,
                NoteValue::from_raw(1),
                Rseed::AfterZip212([u8::MAX; 32]),
            );
            let mut tree = CommitmentTree::empty();
            tree.append(Node::from_cmu(&unspent.cmu())).unwrap();
            let mut spends: Vec<(Note, IncrementalWitness)> = vec![];
            for (seed, value) in (0u8..).zip(self.spent) {
                let rseed = Rseed::AfterZip212([seed; 32]);
                let note = Note::from_parts(recipient, NoteValue::from_raw(*value), rseed);
                let leaf = Node::from_cmu(&note.cmu());
                for (_, witness) in &mut spends {
                    witness.append(leaf).unwrap();
                }
                tree.append(leaf).unwrap();
                spends.push((note, IncrementalWitness::from_tree(tree.clone()).unwrap()));
            }

            let anchor = Anchor::from(tree.root());
            assert_ne!(anchor, Anchor::empty_tree());
            let bundle_type = BundleType::Transactional {
                bundle_required: self.bundle_required,
                padding: Padding::new(self.min_spends, 0),
            };
            let mut builder = Builder::new(Zip212Enforcement::On, bundle_type, anchor);
            for (note, witness) in spends {
                builder
                    .add_spend(full_viewing_key(extsk), note, witness.path().unwrap())
                    .unwrap();
            }
            (builder, anchor)
        }

        /// Checks the contents of `bundle`, its proofs, its spend authorization signatures and its
        /// binding signature.
        fn check(
            &self,
            bundle: Bundle<Authorized, i64>,
            anchor: Anchor,
            params: &(SpendParameters, OutputParameters),
            rng: &mut StdRng,
        ) {
            assert_eq!(bundle.shielded_spends().len(), self.exp_spends);
            assert!(bundle.shielded_outputs().is_empty());
            assert_eq!(*bundle.value_balance(), self.exp_value_balance());
            for spend in bundle.shielded_spends() {
                assert_eq!(*spend.anchor(), anchor.inner());
            }

            // The binding signature commits to the value balance.
            let altered = Bundle::from_parts(
                bundle.shielded_spends().to_vec(),
                vec![],
                bundle.value_balance() + 1,
                *bundle.authorization(),
            )
            .unwrap();
            assert!(!verifies_alone(&altered, params));
            assert!(!verifies_in_batch(altered, params, rng));

            assert!(verifies_alone(&bundle, params));
            assert!(verifies_in_batch(bundle, params, rng));
        }
    }

    /// Whether a [`SaplingVerificationContext`] accepts a bundle without outputs.
    #[cfg(feature = "circuit")]
    fn verifies_alone(
        bundle: &Bundle<Authorized, i64>,
        (spend_params, _): &(SpendParameters, OutputParameters),
    ) -> bool {
        let verifying_key = spend_params.prepared_verifying_key();
        let mut context = SaplingVerificationContext::new();
        bundle.shielded_spends().iter().all(|spend| {
            context.check_spend(
                spend.cv(),
                *spend.anchor(),
                &spend.nullifier().0,
                *spend.rk(),
                &SIGHASH,
                *spend.spend_auth_sig(),
                Proof::read(&spend.zkproof()[..]).unwrap(),
                &verifying_key,
            )
        }) && context.final_check(
            *bundle.value_balance(),
            &SIGHASH,
            bundle.authorization().binding_sig,
        )
    }

    /// Whether a [`BatchValidator`] accepts a batch of only `bundle`.
    #[cfg(feature = "circuit")]
    fn verifies_in_batch(
        bundle: Bundle<Authorized, i64>,
        (spend_params, output_params): &(SpendParameters, OutputParameters),
        rng: &mut StdRng,
    ) -> bool {
        let mut validator = BatchValidator::new();
        validator.check_bundle(bundle, SIGHASH)
            && validator.validate(
                &spend_params.verifying_key(),
                &output_params.verifying_key(),
                rng,
            )
    }

    /// A bundle without outputs that is proved and signed in memory verifies, and its value balance
    /// is the value of its genuine spends.
    #[cfg(feature = "circuit")]
    #[test]
    fn a_bundle_without_outputs_verifies() {
        let mut rng = StdRng::seed_from_u64(0);
        let params = test_parameters();
        let extsk = ExtendedSpendingKey::master(&[7; 32]).unwrap();
        let ask = extsk.expsk().ask().clone();
        for case in NO_OUTPUTS_CASES {
            let (builder, anchor) = case.builder(&extsk);
            assert_eq!(builder.bundle_counts(), Ok((case.exp_spends, 0)));

            let (unproven, _) = builder
                .build::<SpendParameters, OutputParameters, _, i64>(
                    core::slice::from_ref(&extsk),
                    &mut rng,
                )
                .unwrap()
                .unwrap();
            let bundle = unproven
                .create_proofs(&params.0, &params.1, &mut rng, ())
                .apply_signatures(&mut rng, SIGHASH, core::slice::from_ref(&ask))
                .unwrap();

            case.check(bundle, anchor, params, &mut rng);
        }
    }

    /// A PCZT bundle without outputs can be parsed, finalized, updated, proved, signed and
    /// extracted, and the extracted bundle verifies.
    #[cfg(feature = "circuit")]
    #[test]
    fn a_pczt_bundle_without_outputs_verifies() {
        let mut rng = StdRng::seed_from_u64(0);
        let params = test_parameters();
        let extsk = ExtendedSpendingKey::master(&[7; 32]).unwrap();
        for case in NO_OUTPUTS_CASES {
            let (builder, anchor) = case.builder(&extsk);
            assert_eq!(builder.bundle_counts(), Ok((case.exp_spends, 0)));

            let (constructed, meta) = builder.build_for_pczt(&mut rng).unwrap();
            assert_eq!(constructed.anchor(), &anchor);
            assert!(!constructed.anchor_deferred());
            let genuine = (0..case.spent.len())
                .map(|i| meta.spend_index(i).unwrap())
                .collect::<Vec<_>>();
            let mut pczt = crate::pczt::Bundle::parse(
                constructed.spends,
                constructed.outputs,
                constructed.value_sum.to_raw(),
                Some(constructed.anchor.to_bytes()),
                None,
            )
            .unwrap();
            let effects = pczt.extract_effects::<i64>().unwrap().unwrap();
            assert_eq!(effects.shielded_spends().len(), case.exp_spends);
            assert!(effects.shielded_outputs().is_empty());
            assert_eq!(*effects.value_balance(), case.exp_value_balance());

            pczt.finalize_io(SIGHASH, &mut rng).unwrap();
            pczt.update_with(|mut updater| {
                genuine.iter().try_for_each(|index| {
                    updater.update_spend_with(*index, |mut spend| {
                        spend.set_proof_generation_key(extsk.expsk().proof_generation_key())
                    })
                })
            })
            .unwrap();
            pczt.create_proofs(&params.0, &params.1, &mut rng).unwrap();
            for index in genuine {
                pczt.spends_mut()[index]
                    .sign(SIGHASH, extsk.expsk().ask(), &mut rng)
                    .unwrap();
            }
            let bundle = pczt
                .extract::<i64>()
                .unwrap()
                .unwrap()
                .apply_binding_signature(SIGHASH, &mut rng)
                .unwrap();

            case.check(bundle, anchor, params, &mut rng);
        }
    }

    /// The default padding prescribes no spends and two outputs.
    #[test]
    fn the_default_padding_has_two_outputs() {
        let exp_padding = Padding::new(0, 2);

        assert_eq!(Padding::DEFAULT, exp_padding);
        assert_eq!(Padding::default(), exp_padding);
        assert_eq!(
            BundleType::DEFAULT,
            BundleType::Transactional {
                bundle_required: false,
                padding: exp_padding,
            }
        );
    }

    /// A non-empty transactional bundle type with the largest minimums has 255 spends and 255
    /// outputs, or more if the caller requests more. An empty bundle still has none.
    #[test]
    fn the_largest_minimums_follow_the_rule_of_the_counts() {
        let counts = |bundle_required, spends, outputs| {
            let bundle_type = BundleType::Transactional {
                bundle_required,
                padding: Padding::new(u8::MAX, u8::MAX),
            };
            (
                bundle_type.num_spends(spends, outputs),
                bundle_type.num_outputs(spends, outputs),
            )
        };

        assert_eq!(counts(false, 0, 0), (Ok(0), Ok(0)));
        assert_eq!(counts(true, 0, 0), (Ok(255), Ok(255)));
        assert_eq!(counts(false, 1, 0), (Ok(255), Ok(255)));
        assert_eq!(counts(false, 0, 1), (Ok(255), Ok(255)));
        assert_eq!(counts(false, 256, 257), (Ok(256), Ok(257)));
    }

    proptest! {
        /// A non-empty transactional bundle has the requested spends and outputs, or the minimums
        /// of its padding where those are greater. A required bundle has at least one spend.
        #[test]
        fn a_transactional_bundle_type_has_the_minimums_of_its_padding(
            bundle_required in any::<bool>(),
            padding in arb_padding(),
            spends in 0..COUNT_LIMIT,
            outputs in 0..COUNT_LIMIT,
        ) {
            let bundle_type = BundleType::Transactional { bundle_required, padding };
            let (exp_spends, exp_outputs) =
                transactional_counts(bundle_required, padding, spends, outputs);

            prop_assert_eq!(bundle_type.num_spends(spends, outputs), Ok(exp_spends));
            prop_assert_eq!(bundle_type.num_outputs(spends, outputs), Ok(exp_outputs));
        }

        /// A coinbase bundle has its genuine outputs and no spends.
        #[test]
        fn a_coinbase_bundle_is_not_padded(
            spends in 1..COUNT_LIMIT,
            paid in arb_notes(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let outputs = paid.len();
            let exp_counts = (0, outputs);
            let mut builder = deferred_builder(BundleType::Coinbase);
            add_outputs(&mut builder, &paid);

            let builder_counts = builder.bundle_counts();
            let (pczt, _) = builder
                .build_for_pczt(StdRng::from_seed(rng_seed))
                .unwrap();

            prop_assert_eq!(BundleType::Coinbase.num_spends(0, outputs), Ok(exp_counts.0));
            prop_assert_eq!(BundleType::Coinbase.num_outputs(0, outputs), Ok(exp_counts.1));
            prop_assert!(BundleType::Coinbase.num_spends(spends, outputs).is_err());
            prop_assert!(BundleType::Coinbase.num_outputs(spends, outputs).is_err());
            prop_assert_eq!(builder_counts, Ok(exp_counts));
            prop_assert_eq!((pczt.spends().len(), pczt.outputs().len()), exp_counts);
        }

        /// The counts that a caller computes before the build are those of the built bundle, for a
        /// PCZT whose anchor is deferred.
        #[test]
        fn a_built_deferred_bundle_has_the_computed_counts(
            extsk in arb_extended_spending_key(),
            spent in arb_notes(),
            paid in arb_notes(),
            bundle_required in any::<bool>(),
            padding in arb_padding(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let exp_counts =
                transactional_counts(bundle_required, padding, spent.len(), paid.len());
            let mut builder =
                deferred_builder(BundleType::Transactional { bundle_required, padding });
            add_unwitnessed_spends(&mut builder, &full_viewing_key(&extsk), &spent);
            add_outputs(&mut builder, &paid);

            let builder_counts = builder.bundle_counts();
            let (pczt, _) = builder
                .build_for_pczt(StdRng::from_seed(rng_seed))
                .unwrap();

            prop_assert_eq!(builder_counts, Ok(exp_counts));
            prop_assert_eq!((pczt.spends().len(), pczt.outputs().len()), exp_counts);
        }

        /// The counts that a caller computes before the build are those of the built bundle, for a
        /// bundle that is built in memory and for a PCZT, both with a fixed anchor.
        #[cfg(feature = "circuit")]
        #[test]
        fn a_built_bundle_has_the_computed_counts(
            extsk in arb_extended_spending_key(),
            spent in arb_notes(),
            paid in arb_notes(),
            bundle_required in any::<bool>(),
            padding in arb_padding(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let exp_counts =
                transactional_counts(bundle_required, padding, spent.len(), paid.len());
            let bundle_type = BundleType::Transactional { bundle_required, padding };
            let new_builder = || {
                let mut builder =
                    Builder::new(Zip212Enforcement::On, bundle_type, Anchor::empty_tree());
                add_zero_valued_spends(&mut builder, &full_viewing_key(&extsk), &spent);
                add_outputs(&mut builder, &paid);
                builder
            };

            let builder_counts = new_builder().bundle_counts();
            let (pczt, _) = new_builder()
                .build_for_pczt(StdRng::from_seed(rng_seed))
                .unwrap();
            let built = new_builder()
                .build::<MockSpendProver, MockOutputProver, _, i64>(
                    core::slice::from_ref(&extsk),
                    StdRng::from_seed(rng_seed),
                )
                .unwrap();

            prop_assert_eq!(builder_counts, Ok(exp_counts));
            prop_assert_eq!((pczt.spends().len(), pczt.outputs().len()), exp_counts);
            prop_assert_eq!(built.is_none(), exp_counts == (0, 0));
            if let Some((bundle, _)) = built {
                prop_assert_eq!(
                    (bundle.shielded_spends().len(), bundle.shielded_outputs().len()),
                    exp_counts
                );
            }
        }

        /// A builder that has no spends and no outputs, and that need not build a bundle, builds
        /// none, whatever the padding.
        #[cfg(feature = "circuit")]
        #[test]
        fn a_bundle_that_is_not_required_stays_empty(
            padding in arb_padding(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let bundle_type = BundleType::Transactional { bundle_required: false, padding };
            let builder = Builder::new(Zip212Enforcement::On, bundle_type, Anchor::empty_tree());

            let counts = builder.bundle_counts();
            let built = builder
                .build::<MockSpendProver, MockOutputProver, _, i64>(
                    &[],
                    StdRng::from_seed(rng_seed),
                )
                .unwrap();

            prop_assert_eq!(counts, Ok((0, 0)));
            prop_assert!(built.is_none());
        }

        /// Padding only adds dummies: a bundle keeps its genuine spends and outputs, has no more
        /// dummies than the minimums of the padding require, and none if it is empty.
        #[test]
        fn a_bundle_is_padded_to_the_minimum_counts(
            extsk in arb_extended_spending_key(),
            exp_spent in arb_notes(),
            exp_paid in arb_notes(),
            padding in arb_padding(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let exp_counts =
                transactional_counts(false, padding, exp_spent.len(), exp_paid.len());
            let mut builder = deferred_builder(BundleType::DEFAULT);
            add_unwitnessed_spends(&mut builder, &full_viewing_key(&extsk), &exp_spent);
            add_outputs(&mut builder, &exp_paid);

            let builder = builder.with_padding(padding).unwrap();
            let counts = builder.bundle_counts().unwrap();
            let (bundle, meta) = builder
                .build_for_pczt(StdRng::from_seed(rng_seed))
                .unwrap();

            prop_assert_eq!(counts, exp_counts);
            prop_assert_eq!((bundle.spends().len(), bundle.outputs().len()), exp_counts);
            // Only a dummy spend of a deferred bundle has a witness.
            let genuine = bundle.spends().iter().filter(|spend| spend.witness().is_none());
            prop_assert_eq!(genuine.count(), exp_spent.len());
            for (i, exp_note) in exp_spent.iter().enumerate() {
                let spend = &bundle.spends()[meta.spend_index(i).unwrap()];
                prop_assert_eq!(*spend.value(), Some(exp_note.value()));
            }
            for (i, exp_note) in exp_paid.iter().enumerate() {
                let output = &bundle.outputs()[meta.output_index(i).unwrap()];
                prop_assert_eq!(*output.value(), Some(exp_note.value()));
            }
        }

        /// A bundle that is proved as it is built has the same padding, and only its genuine
        /// spends need a key to sign them.
        #[cfg(feature = "circuit")]
        #[test]
        fn a_padded_bundle_can_be_proved_and_signed(
            extsk in arb_extended_spending_key(),
            paid in arb_notes(),
            padding in arb_padding(),
            rng_seed in any::<[u8; 32]>(),
            sighash in any::<[u8; 32]>(),
        ) {
            let mut rng = StdRng::from_seed(rng_seed);
            let ask = extsk.expsk().ask().clone();
            let extsks = [extsk.clone(), extsk];
            let mut builder = two_spend_builder(&extsks).with_padding(padding).unwrap();
            add_outputs(&mut builder, &paid);
            let exp_counts = builder.bundle_counts().unwrap();

            let bundle = prove_with_mocks::<i64>(builder, &extsks, &mut rng)
                .apply_signatures(&mut rng, sighash, &[ask])
                .unwrap();

            let counts = (
                bundle.shielded_spends().len(),
                bundle.shielded_outputs().len(),
            );
            prop_assert_eq!(counts, exp_counts);
            for spend in bundle.shielded_spends() {
                prop_assert!(spend.rk().verify(&sighash, spend.spend_auth_sig()).is_ok());
            }
        }

        /// Building a spend checks its witness against the anchor of the bundle, except for a
        /// zero-valued note, whose anchor the Spend circuit does not constrain.
        #[cfg(feature = "circuit")]
        #[test]
        fn building_a_spend_checks_its_witness_against_the_anchor(
            extsk in arb_extended_spending_key(),
            note in arb_positive_note(MAX_VALUE),
            siblings in vec(arb_node(), usize::from(NOTE_COMMITMENT_TREE_DEPTH)),
            position in any::<u32>().prop_map(|p| Position::from(u64::from(p))),
            other_anchor in arb_anchor(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let witness = MerklePath::from_parts(siblings, position).unwrap();
            let anchor = anchor_of(&note, &witness);
            prop_assume!(other_anchor != anchor);
            let zero_note = Note::from_parts(note.recipient(), NoteValue::ZERO, *note.rseed());
            let build = |note: Note, anchor: Anchor| {
                let mut rng = StdRng::from_seed(rng_seed);
                let proof_generation_key = extsk.expsk().proof_generation_key();
                SpendInfo::new(full_viewing_key(&extsk), note, witness.clone())
                    .prepare(&mut rng)
                    .build::<SpendParameters, _>(Some(proof_generation_key), anchor, &mut rng)
                    .map(|spend| Anchor::from(*spend.anchor()))
            };

            prop_assert_eq!(build(note.clone(), anchor).unwrap(), anchor);
            prop_assert_eq!(build(note, other_anchor).unwrap_err(), Error::AnchorMismatch);
            prop_assert_eq!(build(zero_note, other_anchor).unwrap(), other_anchor);
        }

        /// A transaction from v5 on encodes one anchor for all of its spends, so a dummy spend
        /// must have the anchor of the bundle, whether or not there is a genuine one.
        #[cfg(feature = "circuit")]
        #[test]
        fn every_spend_has_the_anchor_of_the_bundle(
            extsk in arb_extended_spending_key(),
            spent in proptest::option::of(arb_positive_note(MAX_VALUE)),
            siblings in vec(arb_node(), usize::from(NOTE_COMMITMENT_TREE_DEPTH)),
            padding in arb_padding(),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let path = MerklePath::from_parts(siblings, Position::from(0)).unwrap();
            let anchor = spent
                .as_ref()
                .map_or_else(Anchor::empty_tree, |note| anchor_of(note, &path));
            let bundle_type = BundleType::Transactional { bundle_required: true, padding };
            let mut builder = Builder::new(Zip212Enforcement::On, bundle_type, anchor);
            if let Some(note) = spent {
                builder.add_spend(full_viewing_key(&extsk), note, path).unwrap();
            }

            let (bundle, _) = builder
                .build::<SpendParameters, OutputParameters, _, i64>(
                    &[extsk],
                    StdRng::from_seed(rng_seed),
                )
                .unwrap()
                .unwrap();

            prop_assert!(!bundle.shielded_spends().is_empty());
            for spend in bundle.shielded_spends() {
                prop_assert_eq!(*spend.anchor(), anchor.inner());
                prop_assert_eq!(spend.zkproof().anchor, Some(anchor.inner()));
            }
        }

        /// A caller can give the padding in the bundle type, or set it afterwards. A padding that
        /// the caller sets afterwards replaces that of the bundle type.
        #[test]
        fn padding_can_be_set_after_the_bundle_type(
            extsk in arb_extended_spending_key(),
            spent in arb_notes(),
            paid in arb_notes(),
            bundle_required in any::<bool>(),
            replaced in arb_padding(),
            padding in arb_padding(),
        ) {
            let new_builder = |padding| {
                let bundle_type = BundleType::Transactional { bundle_required, padding };
                let mut builder =
                    Builder::new(Zip212Enforcement::On, bundle_type, Anchor::empty_tree());
                add_zero_valued_spends(&mut builder, &full_viewing_key(&extsk), &spent);
                add_outputs(&mut builder, &paid);
                builder
            };
            let exp_counts = new_builder(padding).bundle_counts();

            let builder = new_builder(replaced).with_padding(padding).unwrap();

            prop_assert_eq!(builder.bundle_counts(), exp_counts);
        }

        #[test]
        fn a_coinbase_bundle_refuses_padding(padding in arb_padding()) {
            let builder = deferred_builder(BundleType::Coinbase);

            let result = builder.with_padding(padding);

            prop_assert_eq!(result.err(), Some(Error::BundleTypeNotSatisfiable));
        }
    }
}

#[cfg(test)]
mod value_balance_tests {
    use incrementalmerkletree::Position;
    use proptest::prelude::*;
    use rand::{rngs::StdRng, SeedableRng};

    use crate::{
        note::testing::arb_positive_note, note_encryption::Zip212Enforcement, value::NoteValue,
        zip32::testing::arb_extended_spending_key, Note,
    };

    use super::{
        test_setup::{
            add_outputs, add_unwitnessed_spends, anchor_of, arb_notes, arbitrary_witness,
            deferred_builder, full_viewing_key, MAX_VALUE,
        },
        Builder, BundleType, Error,
    };

    #[cfg(feature = "circuit")]
    use super::testing::prove_with_mocks;

    /// The value balance of a bundle that spends `spent` and has an output like each of `paid`.
    fn balance_of(spent: &[Note], paid: &[Note]) -> i64 {
        let total = |notes: &[Note]| {
            i64::try_from(notes.iter().map(|note| note.value().inner()).sum::<u64>()).unwrap()
        };
        total(spent) - total(paid)
    }

    /// The value of the largest output that a builder with the value balance `balance` accepts.
    fn largest_output(balance: i64) -> u64 {
        balance.abs_diff(i64::MIN)
    }

    /// The value of the largest spend that a builder with the value balance `balance` accepts.
    fn largest_spend(balance: i64) -> u64 {
        balance.abs_diff(i64::MAX)
    }

    /// A note like `note`, but worth `value`.
    fn with_value(note: &Note, value: u64) -> Note {
        Note::from_parts(note.recipient(), NoteValue::from_raw(value), *note.rseed())
    }

    proptest! {
        /// A builder that refuses an output has the value balance and the outputs that it had
        /// before, and accepts the largest output that fits.
        #[test]
        fn a_refused_output_leaves_the_builder_unchanged(
            extsk in arb_extended_spending_key(),
            spent in arb_notes(),
            paid in arb_notes(),
            refused in arb_positive_note(MAX_VALUE),
        ) {
            let mut builder = deferred_builder(BundleType::DEFAULT);
            add_unwitnessed_spends(&mut builder, &full_viewing_key(&extsk), &spent);
            add_outputs(&mut builder, &paid);
            let exp_balance = balance_of(&spent, &paid);
            let largest = largest_output(exp_balance);
            let mut add_output = |value| {
                let result =
                    builder.add_output(None, refused.recipient(), NoteValue::from_raw(value), [0; 512]);
                (result, builder.value_balance::<i64>(), builder.outputs().len())
            };

            let after_refusal = add_output(largest + 1);
            let after_largest = add_output(largest);

            prop_assert_eq!(
                after_refusal,
                (Err(Error::InvalidAmount), exp_balance, paid.len())
            );
            prop_assert_eq!(after_largest, (Ok(()), i64::MIN, paid.len() + 1));
        }

        /// A builder with a deferred anchor that refuses a spend has the value balance and the
        /// spends that it had before, and accepts the largest spend that fits.
        #[test]
        fn a_refused_unwitnessed_spend_leaves_the_builder_unchanged(
            extsk in arb_extended_spending_key(),
            spent in arb_notes(),
            paid in arb_notes(),
            refused in arb_positive_note(MAX_VALUE),
            position in any::<u32>().prop_map(|p| Position::from(u64::from(p))),
        ) {
            let fvk = full_viewing_key(&extsk);
            let mut builder = deferred_builder(BundleType::DEFAULT);
            add_unwitnessed_spends(&mut builder, &fvk, &spent);
            add_outputs(&mut builder, &paid);
            let exp_balance = balance_of(&spent, &paid);
            let largest = largest_spend(exp_balance);
            let mut add_spend = |value| {
                let result =
                    builder.add_spend_unwitnessed(fvk.clone(), with_value(&refused, value), position);
                (result, builder.value_balance::<i64>(), builder.inputs().len())
            };

            let after_refusal = add_spend(largest + 1);
            let after_largest = add_spend(largest);

            prop_assert_eq!(
                after_refusal,
                (Err(Error::InvalidAmount), exp_balance, spent.len())
            );
            prop_assert_eq!(after_largest, (Ok(()), i64::MAX, spent.len() + 1));
        }

        /// A builder with a fixed anchor that refuses a spend has the value balance that it had
        /// before, and no spend.
        #[test]
        fn a_refused_witnessed_spend_leaves_the_builder_unchanged(
            extsk in arb_extended_spending_key(),
            paid in arb_notes(),
            refused in arb_positive_note(MAX_VALUE),
            position in any::<u32>().prop_map(u64::from),
        ) {
            let exp_balance = balance_of(&[], &paid);
            let refused = with_value(&refused, largest_spend(exp_balance) + 1);
            let witness = arbitrary_witness(position);
            let mut builder = Builder::new(
                Zip212Enforcement::On,
                BundleType::DEFAULT,
                anchor_of(&refused, &witness),
            );
            add_outputs(&mut builder, &paid);

            let result = builder.add_spend(full_viewing_key(&extsk), refused, witness);

            prop_assert_eq!(result, Err(Error::InvalidAmount));
            prop_assert_eq!(builder.value_balance::<i64>(), exp_balance);
            prop_assert!(builder.inputs().is_empty());
        }

        /// A builder that refused a spend and an output builds a PCZT bundle of the spends and
        /// outputs that it accepted, and the two agree on the value balance.
        #[test]
        fn a_pczt_bundle_can_be_built_after_a_refusal(
            extsk in arb_extended_spending_key(),
            spent in arb_notes(),
            paid in arb_notes(),
            refused in arb_positive_note(MAX_VALUE),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let fvk = full_viewing_key(&extsk);
            let mut builder = deferred_builder(BundleType::DEFAULT);
            add_unwitnessed_spends(&mut builder, &fvk, &spent);
            add_outputs(&mut builder, &paid);
            let exp_balance = balance_of(&spent, &paid);

            let spend_result = builder.add_spend_unwitnessed(
                fvk,
                with_value(&refused, largest_spend(exp_balance) + 1),
                Position::from(0),
            );
            let output_result = builder.add_output(
                None,
                refused.recipient(),
                NoteValue::from_raw(largest_output(exp_balance) + 1),
                [0; 512],
            );
            let builder_balance = builder.try_value_balance::<i64>();
            let (bundle, _) = builder
                .build_for_pczt(StdRng::from_seed(rng_seed))
                .unwrap();

            prop_assert_eq!(spend_result, Err(Error::InvalidAmount));
            prop_assert_eq!(output_result, Err(Error::InvalidAmount));
            prop_assert_eq!(builder_balance, Ok(exp_balance));
            prop_assert_eq!(bundle.value_sum().to_raw(), i128::from(exp_balance));
        }

        /// A builder that refused an output builds a bundle in memory of the spend and outputs
        /// that it accepted, and the two agree on the value balance.
        #[cfg(feature = "circuit")]
        #[test]
        fn a_bundle_can_be_built_after_a_refusal(
            extsk in arb_extended_spending_key(),
            spent in arb_positive_note(MAX_VALUE),
            paid in arb_notes(),
            position in any::<u32>().prop_map(u64::from),
            rng_seed in any::<[u8; 32]>(),
        ) {
            let witness = arbitrary_witness(position);
            let mut builder = Builder::new(
                Zip212Enforcement::On,
                BundleType::DEFAULT,
                anchor_of(&spent, &witness),
            );
            builder
                .add_spend(full_viewing_key(&extsk), spent.clone(), witness)
                .unwrap();
            add_outputs(&mut builder, &paid);
            let exp_balance = balance_of(core::slice::from_ref(&spent), &paid);

            let result = builder.add_output(
                None,
                spent.recipient(),
                NoteValue::from_raw(largest_output(exp_balance) + 1),
                [0; 512],
            );
            let builder_balance = builder.try_value_balance::<i64>();
            let bundle =
                prove_with_mocks::<i64>(builder, &[extsk], &mut StdRng::from_seed(rng_seed));

            prop_assert_eq!(result, Err(Error::InvalidAmount));
            prop_assert_eq!(builder_balance, Ok(exp_balance));
            prop_assert_eq!(*bundle.value_balance(), exp_balance);
        }

        /// A caller gets the value balance in a type that can hold it, and an error for a type
        /// that cannot.
        #[test]
        fn a_value_balance_must_fit_the_type_of_the_caller(
            excess in arb_positive_note(MAX_VALUE),
        ) {
            let mut builder = deferred_builder(BundleType::DEFAULT);
            add_outputs(
                &mut builder,
                &[with_value(&excess, u64::from(i32::MIN.unsigned_abs()))],
            );
            let at_the_limit = builder.try_value_balance::<i32>();
            add_outputs(&mut builder, core::slice::from_ref(&excess));
            let exp_balance = i64::from(i32::MIN) - balance_of(core::slice::from_ref(&excess), &[]);

            prop_assert_eq!(at_the_limit, Ok(i32::MIN));
            prop_assert_eq!(builder.try_value_balance::<i32>(), Err(Error::InvalidAmount));
            prop_assert_eq!(builder.try_value_balance::<i64>(), Ok(exp_balance));
        }
    }
}
