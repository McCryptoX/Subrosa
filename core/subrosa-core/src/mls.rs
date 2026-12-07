//! Group-first MLS (RFC 9420) protocol layer using `openmls` with NSA CNSA 2.0+
//! (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`), formal `libcrux` crypto,
//! unified `SQLCipher` persistence, and serverless commit / fork-resolution logic.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use openmls::{
    credentials::{BasicCredential, CredentialWithKey},
    group::{
        GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, StagedCommit, StagedWelcome,
    },
    key_packages::{KeyPackage, KeyPackageBundle, KeyPackageIn},
    prelude::{
        Ciphersuite, LeafNodeIndex, LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn,
        OpenMlsProvider, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent,
        ProtocolVersion, Sender, SenderRatchetConfiguration,
    },
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_sqlite_storage::SqliteStorageProvider;
use rusqlite::Connection;
use sha2::{Digest, Sha512};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

use crate::{
    error::{Result, SubrosaError},
    storage::JsonCodec,
};

/// Identity and signature key of a leaf that a commit wants to add to a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedLeaf {
    /// MLS basic credential identity (`device_id` bytes).
    pub identity: Vec<u8>,
    /// MLS leaf signature public key.
    pub signature_key: Vec<u8>,
}

/// Experimental IETF draft PQ ciphersuite (`0x0906`): ML-KEM-1024 + AES-256-GCM + SHA-512 + ML-DSA-87.
pub const SUBROSA_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87;

/// Retained decryption generation window per sender within an MLS epoch.
///
/// Async Tor / offline-queue retries can legitimately reorder bursts past `OpenMLS`'s default
/// window of `5`, triggering false `TooDistantInThePast` decryption failures. Keys are still
/// deleted immediately upon decryption or epoch advancement.
pub const MLS_OUT_OF_ORDER_TOLERANCE: u32 = 64;

/// Maximum skipped decryption generations accepted forward within a single MLS epoch.
pub const MLS_MAX_FORWARD_DISTANCE: u32 = 1000;

/// Number of recent past MLS epochs retained for decrypting in-flight frames that cross
/// an asynchronous serverless Commit over the overlay network.
pub const MLS_MAX_PAST_EPOCHS: usize = 3;

/// `OpenMLS` provider binding `openmls_libcrux_crypto` and our shared `SQLCipher` `Connection`.
pub struct SubrosaMlsProvider<'conn> {
    crypto: CryptoProvider,
    storage: SqliteStorageProvider<JsonCodec, &'conn Connection>,
}

impl<'conn> SubrosaMlsProvider<'conn> {
    /// Creates an MLS provider borrowing an open `SQLCipher` `Connection`.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if `CryptoProvider` initialization fails.
    pub fn new(conn: &'conn Connection) -> Result<Self> {
        let crypto =
            CryptoProvider::new().map_err(|e| SubrosaError::Mls(format!("crypto init: {e:?}")))?;
        let storage = SqliteStorageProvider::new(conn);
        Ok(Self { crypto, storage })
    }
}

impl fmt::Debug for SubrosaMlsProvider<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubrosaMlsProvider")
            .field("ciphersuite", &SUBROSA_CIPHERSUITE)
            .finish()
    }
}

impl<'conn> OpenMlsProvider for SubrosaMlsProvider<'conn> {
    type CryptoProvider = CryptoProvider;
    type RandProvider = CryptoProvider;
    type StorageProvider = SqliteStorageProvider<JsonCodec, &'conn Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

/// Output of adding one or more device key packages to a group.
#[derive(Debug, Clone)]
pub struct AddMembersOutcome {
    /// Serialized MLS Commit (`PrivateMessage`) for existing members.
    pub commit_bytes: Vec<u8>,
    /// Serialized MLS Welcome for newly added devices.
    pub welcome_bytes: Vec<u8>,
    /// Group epoch after merging the commit.
    pub new_epoch: u64,
    /// RFC 9420 epoch authenticator for fork detection.
    pub epoch_authenticator: Vec<u8>,
}

/// Output of a membership removal or PCS self-update commit.
#[derive(Debug, Clone)]
pub struct CommitOutcome {
    /// Serialized MLS Commit (`PrivateMessage`).
    pub commit_bytes: Vec<u8>,
    /// Group epoch after merging the commit.
    pub new_epoch: u64,
    /// RFC 9420 epoch authenticator for fork detection.
    pub epoch_authenticator: Vec<u8>,
}

/// Decoded inbound MLS protocol event.
#[derive(Clone)]
pub enum ProcessedMlsEvent {
    /// Decrypted application text payload (body redacted in `Debug`).
    ApplicationMessage {
        /// Sender basic credential identity bytes (e.g. `device_id`).
        sender_identity: Vec<u8>,
        /// Plaintext UTF-8/bytes payload.
        plaintext: Vec<u8>,
        /// Epoch in which the message was authenticated.
        epoch: u64,
    },
    /// Validated commit applied to the group state.
    CommitApplied {
        /// New group epoch after merging.
        new_epoch: u64,
        /// Updated epoch authenticator.
        epoch_authenticator: Vec<u8>,
    },
    /// Standalone proposal queued for the next commit.
    ProposalStored,
}

impl fmt::Debug for ProcessedMlsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplicationMessage {
                sender_identity,
                epoch,
                ..
            } => f
                .debug_struct("ApplicationMessage")
                .field("sender_identity_len", &sender_identity.len())
                .field("epoch", epoch)
                .field("plaintext", &"[REDACTED]")
                .finish(),
            Self::CommitApplied {
                new_epoch,
                epoch_authenticator,
            } => f
                .debug_struct("CommitApplied")
                .field("new_epoch", new_epoch)
                .field("epoch_authenticator_len", &epoch_authenticator.len())
                .finish(),
            Self::ProposalStored => f.write_str("ProposalStored"),
        }
    }
}

/// Stateless helpers orchestrating `OpenMLS` groups on top of `SubrosaMlsProvider`.
#[derive(Debug, Default)]
pub struct MlsService {}

impl MlsService {
    /// Generates and stores the device's single, stable MLS signature key pair.
    ///
    /// Its public key is committed to in the root-signed `DeviceCert`, which lets every peer
    /// check that an MLS leaf claiming a `device_id` really belongs to that device.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if key generation or storage fails.
    pub fn create_device_signature_keypair(
        provider: &SubrosaMlsProvider<'_>,
    ) -> Result<SignatureKeyPair> {
        let pair = SignatureKeyPair::generate(
            provider.crypto(),
            SUBROSA_CIPHERSUITE.signature_algorithm(),
        )
        .map_err(|e| SubrosaError::Mls(format!("sig keygen failed: {e:?}")))?;
        pair.store(provider.storage())
            .map_err(|e| SubrosaError::Mls(format!("sig store failed: {e}")))?;
        Ok(pair)
    }

    /// Loads a stored MLS signature key pair by its public key.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if the key pair is not stored.
    pub fn load_signature_keypair(
        provider: &SubrosaMlsProvider<'_>,
        public_key: &[u8],
    ) -> Result<SignatureKeyPair> {
        SignatureKeyPair::read(
            provider.storage(),
            public_key,
            SUBROSA_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| SubrosaError::Mls("missing local mls signature keypair".into()))
    }

    /// Builds a serialized `KeyPackage` for `identity_bytes` signed by the device's stable
    /// MLS signature key, storing the key pair so groups created from it can sign.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if storing the key or building the package fails.
    pub fn generate_key_package(
        provider: &SubrosaMlsProvider<'_>,
        identity_bytes: &[u8],
        signature_keys: &SignatureKeyPair,
    ) -> Result<(CredentialWithKey, Vec<u8>)> {
        signature_keys
            .store(provider.storage())
            .map_err(|e| SubrosaError::Mls(format!("sig store failed: {e}")))?;
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(identity_bytes.to_vec()).into(),
            signature_key: signature_keys.public().into(),
        };
        let bundle: KeyPackageBundle = KeyPackage::builder()
            .build(
                SUBROSA_CIPHERSUITE,
                provider,
                &signature_keys.signer(provider.crypto()),
                credential_with_key.clone(),
            )
            .map_err(|e| SubrosaError::Mls(format!("key package build failed: {e:?}")))?;
        let kp_bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| SubrosaError::Mls(format!("key package serialize failed: {e}")))?;
        Ok((credential_with_key, kp_bytes))
    }

    /// Validates a serialized `KeyPackage` and returns the leaf it would add.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if the package is malformed or its signature is invalid.
    pub fn key_package_leaf(
        provider: &SubrosaMlsProvider<'_>,
        kp_bytes: &[u8],
    ) -> Result<ProposedLeaf> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(kp_bytes)
            .map_err(|e| SubrosaError::Mls(format!("key package decode failed: {e}")))?;
        let kp = kp_in
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| SubrosaError::Mls(format!("key package invalid: {e:?}")))?;
        if kp.ciphersuite() != SUBROSA_CIPHERSUITE {
            return Err(SubrosaError::Mls("key package ciphersuite mismatch".into()));
        }
        let leaf = kp.leaf_node();
        Ok(ProposedLeaf {
            identity: leaf.credential().serialized_content().to_vec(),
            signature_key: leaf.signature_key().as_slice().to_vec(),
        })
    }

    /// Returns `(identity, signature_key)` for every current member of `group`.
    #[must_use]
    pub fn member_leaves(group: &MlsGroup) -> Vec<ProposedLeaf> {
        group
            .members()
            .map(|m| ProposedLeaf {
                identity: m.credential.serialized_content().to_vec(),
                signature_key: m.signature_key.clone(),
            })
            .collect()
    }

    /// Generates a new MLS signing identity, stores its private key in `SQLCipher`,
    /// and builds a serialized `KeyPackage` ready for contact/device exchange.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if key generation or serialization fails.
    pub fn generate_identity_and_key_package(
        provider: &SubrosaMlsProvider<'_>,
        identity_bytes: &[u8],
    ) -> Result<(CredentialWithKey, SignatureKeyPair, Vec<u8>)> {
        let credential = BasicCredential::new(identity_bytes.to_vec());
        let signature_keys = SignatureKeyPair::generate(
            provider.crypto(),
            SUBROSA_CIPHERSUITE.signature_algorithm(),
        )
        .map_err(|e| SubrosaError::Mls(format!("sig keygen failed: {e:?}")))?;
        signature_keys
            .store(provider.storage())
            .map_err(|e| SubrosaError::Mls(format!("sig store failed: {e}")))?;

        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signature_keys.public().into(),
        };

        let bundle: KeyPackageBundle = KeyPackage::builder()
            .build(
                SUBROSA_CIPHERSUITE,
                provider,
                &signature_keys.signer(provider.crypto()),
                credential_with_key.clone(),
            )
            .map_err(|e| SubrosaError::Mls(format!("key package build failed: {e:?}")))?;

        let kp_bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| SubrosaError::Mls(format!("key package serialize failed: {e}")))?;

        Ok((credential_with_key, signature_keys, kp_bytes))
    }

    /// Creates a new MLS group with ratchet-tree extension enabled (serverless Welcome joins).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if group creation fails.
    pub fn create_group(
        provider: &SubrosaMlsProvider<'_>,
        signer: &SignatureKeyPair,
        credential_with_key: CredentialWithKey,
        group_id_bytes: &[u8],
    ) -> Result<MlsGroup> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUBROSA_CIPHERSUITE)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(MLS_MAX_PAST_EPOCHS)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                MLS_OUT_OF_ORDER_TOLERANCE,
                MLS_MAX_FORWARD_DISTANCE,
            ))
            .build();

        MlsGroup::new_with_group_id(
            provider,
            &signer.signer(provider.crypto()),
            &config,
            GroupId::from_slice(group_id_bytes),
            credential_with_key,
        )
        .map_err(|e| SubrosaError::Mls(format!("create_group failed: {e:?}")))
    }

    /// Loads an existing persisted MLS group from `SQLCipher` storage.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if loading fails or the group does not exist.
    pub fn load_group(
        provider: &SubrosaMlsProvider<'_>,
        group_id_bytes: &[u8],
    ) -> Result<MlsGroup> {
        MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id_bytes))
            .map_err(|e| SubrosaError::Mls(format!("load_group failed: {e}")))?
            .ok_or_else(|| SubrosaError::Mls("mls group not found".into()))
    }

    /// Removes all persisted `OpenMLS` state for a group if present.
    ///
    /// Returns `Ok(())` when no MLS group exists (e.g. a group still in `recovering` state).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if loading or deleting the MLS group state fails.
    pub fn delete_group(provider: &SubrosaMlsProvider<'_>, group_id_bytes: &[u8]) -> Result<()> {
        if let Some(mut group) =
            MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id_bytes))
                .map_err(|e| SubrosaError::Mls(format!("load_group failed: {e}")))?
        {
            group
                .delete(provider.storage())
                .map_err(|e| SubrosaError::Mls(format!("delete_group failed: {e}")))?;
        }
        Ok(())
    }

    /// Adds one or more serialized `KeyPackage`s to an existing group and merges the commit.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if key-package validation, commit generation, or merge fails.
    pub fn add_members(
        provider: &SubrosaMlsProvider<'_>,
        group: &mut MlsGroup,
        signer: &SignatureKeyPair,
        key_packages_bytes: &[&[u8]],
    ) -> Result<AddMembersOutcome> {
        let mut key_packages = Vec::with_capacity(key_packages_bytes.len());
        for raw_kp in key_packages_bytes {
            let kp_in = KeyPackageIn::tls_deserialize_exact(raw_kp)
                .map_err(|e| SubrosaError::Mls(format!("key_package decode failed: {e}")))?;
            let validated = kp_in
                .validate(provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| SubrosaError::Mls(format!("key_package validation failed: {e:?}")))?;
            key_packages.push(validated);
        }

        let (commit_out, welcome_out, _group_info) = group
            .add_members(provider, &signer.signer(provider.crypto()), &key_packages)
            .map_err(|e| SubrosaError::Mls(format!("add_members failed: {e:?}")))?;

        group
            .merge_pending_commit(provider)
            .map_err(|e| SubrosaError::Mls(format!("merge_pending_commit failed: {e:?}")))?;

        let commit_bytes = commit_out
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("commit serialize failed: {e:?}")))?;
        let welcome_bytes = welcome_out
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("welcome serialize failed: {e:?}")))?;

        Ok(AddMembersOutcome {
            commit_bytes,
            welcome_bytes,
            new_epoch: group.epoch().as_u64(),
            epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
        })
    }

    /// Atomically replaces one or more removed leaf indices (e.g., an old device after backup
    /// restore) with a fresh `KeyPackage` in a single MLS epoch commit.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if validation, commit construction, or merge fails.
    pub fn replace_member_atomic(
        provider: &SubrosaMlsProvider<'_>,
        group: &mut MlsGroup,
        signer: &SignatureKeyPair,
        remove_leaves: &[LeafNodeIndex],
        new_key_package_bytes: &[u8],
    ) -> Result<AddMembersOutcome> {
        let kp_in = KeyPackageIn::tls_deserialize_exact(new_key_package_bytes)
            .map_err(|e| SubrosaError::Mls(format!("key_package decode failed: {e}")))?;
        let validated_kp = kp_in
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|e| SubrosaError::Mls(format!("key_package validation failed: {e:?}")))?;

        let commit_bundle = group
            .commit_builder()
            .propose_removals(remove_leaves.iter().copied())
            .propose_adds([validated_kp])
            .load_psks(provider.storage())
            .map_err(|e| SubrosaError::Mls(format!("replace_member load_psks failed: {e:?}")))?
            .use_ratchet_tree_extension(true)
            .build(
                provider.rand(),
                provider.crypto(),
                &signer.signer(provider.crypto()),
                |_| true,
            )
            .map_err(|e| SubrosaError::Mls(format!("replace_member build failed: {e:?}")))?
            .stage_commit(provider)
            .map_err(|e| SubrosaError::Mls(format!("replace_member stage failed: {e:?}")))?;

        let (commit_out, welcome_opt, _group_info) = commit_bundle.into_messages();
        group
            .merge_pending_commit(provider)
            .map_err(|e| SubrosaError::Mls(format!("merge_pending_commit failed: {e:?}")))?;

        let welcome_msg = welcome_opt
            .ok_or_else(|| SubrosaError::Mls("missing welcome in replace_member".into()))?;
        let commit_bytes = commit_out
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("commit serialize failed: {e:?}")))?;
        let welcome_bytes = welcome_msg
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("welcome serialize failed: {e:?}")))?;

        Ok(AddMembersOutcome {
            commit_bytes,
            welcome_bytes,
            new_epoch: group.epoch().as_u64(),
            epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
        })
    }

    /// Enforces the P0 safe fork rule: only auto-requeue unacknowledged messages from a
    /// discarded branch when the winning branch involved zero membership changes.
    #[must_use]
    pub const fn should_auto_requeue_after_fork(
        winning_branch_had_membership_change: bool,
    ) -> bool {
        !winning_branch_had_membership_change
    }

    /// Joins an existing MLS group from a serialized `MlsMessageOut` Welcome message.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if the Welcome message is invalid or cannot be decrypted.
    pub fn join_from_welcome(
        provider: &SubrosaMlsProvider<'_>,
        welcome_bytes: &[u8],
    ) -> Result<MlsGroup> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| SubrosaError::Mls(format!("welcome decode failed: {e}")))?;
        let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
            return Err(SubrosaError::Mls("expected welcome message".into()));
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(MLS_MAX_PAST_EPOCHS)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                MLS_OUT_OF_ORDER_TOLERANCE,
                MLS_MAX_FORWARD_DISTANCE,
            ))
            .build();

        let staged = StagedWelcome::new_from_welcome(provider, &join_cfg, welcome, None)
            .map_err(|e| SubrosaError::Mls(format!("staged_welcome failed: {e:?}")))?;
        staged
            .into_group(provider)
            .map_err(|e| SubrosaError::Mls(format!("welcome into_group failed: {e:?}")))
    }

    /// Removes specified leaf indices (e.g., revoked device or removed member) and advances epoch.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if removal or commit merge fails.
    pub fn remove_members(
        provider: &SubrosaMlsProvider<'_>,
        group: &mut MlsGroup,
        signer: &SignatureKeyPair,
        leaf_indices: &[LeafNodeIndex],
    ) -> Result<CommitOutcome> {
        let (commit_out, _welcome_opt, _group_info) = group
            .remove_members(provider, &signer.signer(provider.crypto()), leaf_indices)
            .map_err(|e| SubrosaError::Mls(format!("remove_members failed: {e:?}")))?;

        group
            .merge_pending_commit(provider)
            .map_err(|e| SubrosaError::Mls(format!("merge_pending_commit failed: {e:?}")))?;

        let commit_bytes = commit_out
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("commit serialize failed: {e:?}")))?;

        Ok(CommitOutcome {
            commit_bytes,
            new_epoch: group.epoch().as_u64(),
            epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
        })
    }

    /// Performs a Post-Compromise-Security (PCS) self-update commit rotating leaf keys.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if self-update or commit merge fails.
    pub fn self_update(
        provider: &SubrosaMlsProvider<'_>,
        group: &mut MlsGroup,
        signer: &SignatureKeyPair,
    ) -> Result<CommitOutcome> {
        let bundle = group
            .self_update(
                provider,
                &signer.signer(provider.crypto()),
                LeafNodeParameters::default(),
            )
            .map_err(|e| SubrosaError::Mls(format!("self_update failed: {e:?}")))?;

        group
            .merge_pending_commit(provider)
            .map_err(|e| SubrosaError::Mls(format!("merge_pending_commit failed: {e:?}")))?;

        let (commit_out, _welcome_opt, _group_info) = bundle.into_messages();
        let commit_bytes = commit_out
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("commit serialize failed: {e:?}")))?;

        Ok(CommitOutcome {
            commit_bytes,
            new_epoch: group.epoch().as_u64(),
            epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
        })
    }

    /// Encrypts an application text payload under the current MLS epoch secret tree.
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if encryption or serialization fails.
    pub fn encrypt_application_message(
        provider: &SubrosaMlsProvider<'_>,
        group: &mut MlsGroup,
        signer: &SignatureKeyPair,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let msg_out = group
            .create_message(provider, &signer.signer(provider.crypto()), plaintext)
            .map_err(|e| SubrosaError::Mls(format!("create_message failed: {e:?}")))?;
        msg_out
            .to_bytes()
            .map_err(|e| SubrosaError::Mls(format!("message serialize failed: {e:?}")))
    }

    /// Processes an incoming serialized MLS protocol message (Application, Commit, or Proposal).
    ///
    /// # Errors
    /// Returns [`SubrosaError::Mls`] if deserialization, authentication, or commit merge fails.
    ///
    /// `authorize_add` decides, before anything is merged, whether each leaf a commit adds is
    /// backed by a certificate for its device. Commits adding an unauthorized leaf are rejected.
    pub fn process_incoming(
        provider: &SubrosaMlsProvider<'_>,
        group: &mut MlsGroup,
        msg_bytes: &[u8],
        authorize_add: &dyn Fn(&ProposedLeaf) -> bool,
    ) -> Result<ProcessedMlsEvent> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(msg_bytes)
            .map_err(|e| SubrosaError::Mls(format!("mls message decode failed: {e}")))?;
        let proto_msg = msg_in
            .try_into_protocol_message()
            .map_err(|e| SubrosaError::Mls(format!("expected protocol message: {e:?}")))?;

        let processed = group
            .process_message(provider, proto_msg)
            .map_err(|e| SubrosaError::Mls(format!("process_message failed: {e:?}")))?;

        let epoch = processed.epoch().as_u64();
        let sender_identity = processed.credential().serialized_content().to_vec();
        let committer = match processed.sender() {
            Sender::Member(leaf) => Some(*leaf),
            _ => None,
        };

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                Ok(ProcessedMlsEvent::ApplicationMessage {
                    sender_identity,
                    plaintext: app_msg.into_bytes(),
                    epoch,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                validate_commit_identities(group, &staged, committer, authorize_add)?;
                group
                    .merge_staged_commit(provider, *staged)
                    .map_err(|e| SubrosaError::Mls(format!("merge_staged_commit failed: {e:?}")))?;
                Ok(ProcessedMlsEvent::CommitApplied {
                    new_epoch: group.epoch().as_u64(),
                    epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
                })
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(provider.storage(), *proposal)
                    .map_err(|e| {
                        SubrosaError::Mls(format!("store_pending_proposal failed: {e}"))
                    })?;
                Ok(ProcessedMlsEvent::ProposalStored)
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                group
                    .store_pending_proposal(provider.storage(), *proposal)
                    .map_err(|e| {
                        SubrosaError::Mls(format!("store_external_proposal failed: {e}"))
                    })?;
                Ok(ProcessedMlsEvent::ProposalStored)
            }
            ProcessedMessageContent::OwnPendingCommit => {
                group.merge_pending_commit(provider).map_err(|e| {
                    SubrosaError::Mls(format!("merge_pending_commit failed: {e:?}"))
                })?;
                Ok(ProcessedMlsEvent::CommitApplied {
                    new_epoch: group.epoch().as_u64(),
                    epoch_authenticator: group.epoch_authenticator().as_slice().to_vec(),
                })
            }
            ProcessedMessageContent::OwnPrivateMessage => Err(SubrosaError::Mls(
                "ignoring own echoed private message".into(),
            )),
        }
    }

    /// Finds the active leaf index matching a credential's serialized identity bytes.
    #[must_use]
    pub fn find_member_leaf_index(
        group: &MlsGroup,
        identity_bytes: &[u8],
    ) -> Option<LeafNodeIndex> {
        group
            .members()
            .find(|m| m.credential.serialized_content() == identity_bytes)
            .map(|m| m.index)
    }
}

/// Rejects commits that would let one leaf claim another member's device identity.
///
/// Subrosa routes and attributes messages by the MLS credential identity (`device_id`).
/// Without this check any member could add a second leaf, or rewrite its own leaf, under the
/// identity of another member and then send messages that are attributed to that member.
fn validate_commit_identities(
    group: &MlsGroup,
    staged: &StagedCommit,
    committer: Option<LeafNodeIndex>,
    authorize_add: &dyn Fn(&ProposedLeaf) -> bool,
) -> Result<()> {
    let current: BTreeMap<LeafNodeIndex, ProposedLeaf> = group
        .members()
        .map(|m| {
            (
                m.index,
                ProposedLeaf {
                    identity: m.credential.serialized_content().to_vec(),
                    signature_key: m.signature_key.clone(),
                },
            )
        })
        .collect();
    let removed: BTreeSet<LeafNodeIndex> = staged
        .remove_proposals()
        .map(|p| p.remove_proposal().removed())
        .collect();
    let mut taken: BTreeSet<Vec<u8>> = current
        .iter()
        .filter(|(idx, _)| !removed.contains(idx))
        .map(|(_, leaf)| leaf.identity.clone())
        .collect();

    for add in staged.add_proposals() {
        let leaf_node = add.add_proposal().key_package().leaf_node();
        let leaf = ProposedLeaf {
            identity: leaf_node.credential().serialized_content().to_vec(),
            signature_key: leaf_node.signature_key().as_slice().to_vec(),
        };
        if !taken.insert(leaf.identity.clone()) {
            return Err(SubrosaError::Mls(
                "commit adds a duplicate member identity".into(),
            ));
        }
        if !authorize_add(&leaf) {
            return Err(SubrosaError::Mls(
                "commit adds a member without a matching device certificate".into(),
            ));
        }
    }

    for update in staged.update_proposals() {
        let Sender::Member(leaf) = update.sender() else {
            return Err(SubrosaError::Mls("update proposal from non-member".into()));
        };
        let new_leaf = update.update_proposal().leaf_node();
        if !current
            .get(leaf)
            .is_some_and(|old| same_leaf_identity(old, new_leaf))
        {
            return Err(SubrosaError::Mls("update changes member identity".into()));
        }
    }

    if let Some(path_leaf) = staged.update_path_leaf_node() {
        let unchanged = committer
            .and_then(|leaf| current.get(&leaf))
            .is_some_and(|old| same_leaf_identity(old, path_leaf));
        if !unchanged {
            return Err(SubrosaError::Mls(
                "commit path changes member identity".into(),
            ));
        }
    }
    Ok(())
}

/// Device MLS signature keys are stable and certified, so neither may change in place.
fn same_leaf_identity(old: &ProposedLeaf, new_leaf: &openmls::prelude::LeafNode) -> bool {
    old.identity.as_slice() == new_leaf.credential().serialized_content()
        && old.signature_key.as_slice() == new_leaf.signature_key().as_slice()
}

// =============================================================================
// Serverless MLS Commit Ordering & Fork-Resolution Primitives (Stage 1 & Stage 2)
// =============================================================================

/// Candidate commit competing for the same `parent_epoch` in a serverless group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitCandidate {
    /// Target epoch number (`parent_epoch + 1`).
    pub target_epoch: u64,
    /// Canonical `SHA-256(serialized_mls_commit)`.
    pub commit_digest: [u8; 32],
    /// Digest of parent commit.
    pub parent_commit_id: [u8; 32],
    /// Authoring device ID.
    pub committer_device_id: String,
}

/// Computes canonical `SHA-512` (truncated to 256 bits) commit digest for tie-breaking.
#[must_use]
pub fn compute_commit_digest(serialized_commit: &[u8]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(b"subrosa-commit-digest-cnsa2-v2");
    hasher.update(serialized_commit);
    let digest: [u8; 64] = hasher.finalize().into();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Stage-1 deterministic tie-breaker: `(target_epoch ASC, commit_digest ASC)`.
#[must_use]
pub fn select_canonical_commit(candidates: &[CommitCandidate]) -> Option<&CommitCandidate> {
    candidates.iter().min_by(|a, b| {
        a.target_epoch
            .cmp(&b.target_epoch)
            .then_with(|| a.commit_digest.cmp(&b.commit_digest))
    })
}

/// Deterministically elects the active device responsible for the next routine PCS `self_update`.
#[must_use]
pub fn select_pcs_update_leader(
    epoch_authenticator: &[u8],
    active_device_ids: &[String],
) -> Option<String> {
    if active_device_ids.is_empty() {
        return None;
    }
    let mut sorted = active_device_ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut hasher = Sha512::new();
    hasher.update(b"subrosa-pcs-leader-cnsa2-v2");
    hasher.update(epoch_authenticator);
    let digest = hasher.finalize();

    let idx_u64 = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let idx = usize::try_from(idx_u64 % (sorted.len() as u64)).ok()?;
    sorted.into_iter().nth(idx)
}

/// Comparison of local vs. remote epoch state for serverless fork detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkStatus {
    /// Both devices share the exact same epoch and authenticator.
    InSync,
    /// Local state is strictly ahead (remote may just need pending commits).
    LocalAhead,
    /// Remote state is strictly ahead (local should fetch/apply missing commits).
    RemoteAhead,
    /// Same epoch with divergent `epoch_authenticator`: confirmed MLS state fork!
    ForkDetected,
}

/// Detects whether two devices in a serverless group have diverged onto a state fork.
#[must_use]
pub fn detect_fork(
    local_epoch: u64,
    local_authenticator: &[u8],
    remote_epoch: u64,
    remote_authenticator: &[u8],
) -> ForkStatus {
    match local_epoch.cmp(&remote_epoch) {
        Ordering::Greater => ForkStatus::LocalAhead,
        Ordering::Less => ForkStatus::RemoteAhead,
        Ordering::Equal => {
            if local_authenticator == remote_authenticator {
                ForkStatus::InSync
            } else {
                ForkStatus::ForkDetected
            }
        }
    }
}

/// Summary of one diverged fork branch for deterministic winner selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchSummary {
    /// Number of valid commits along this branch since the common ancestor.
    pub chain_len: u64,
    /// Lowest commit digest at the branch root.
    pub root_commit_digest: [u8; 32],
}

/// Selects the winning branch deterministically: `(chain_len DESC, root_commit_digest ASC)`.
#[must_use]
pub fn compare_branches(a: &BranchSummary, b: &BranchSummary) -> Ordering {
    b.chain_len
        .cmp(&a.chain_len)
        .then_with(|| a.root_commit_digest.cmp(&b.root_commit_digest))
}

/// Membership change event exchanged during Stage-2 fork healing (`reboot` / CRDT merge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipEventKind {
    /// Device joined or was re-added.
    Add,
    /// Device was explicitly removed / revoked.
    Remove,
}

/// Signed membership change event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipEvent {
    /// Target device identifier.
    pub device_id: String,
    /// Add vs. Remove.
    pub kind: MembershipEventKind,
    /// Epoch in which the event was authored.
    pub epoch: u64,
}

/// Reconciles concurrent membership events across forked branches with **Remove-Wins** security.
///
/// Any `Remove` event for a `device_id` beats concurrent `Add` events for that same device
/// so a revoked/compromised device can never sneak back in during partition healing.
#[must_use]
pub fn reconcile_membership_remove_wins(events: &[MembershipEvent]) -> Vec<String> {
    let mut has_remove: BTreeSet<&str> = BTreeSet::new();
    let mut latest_add: BTreeMap<&str, u64> = BTreeMap::new();

    for ev in events {
        match ev.kind {
            MembershipEventKind::Remove => {
                has_remove.insert(ev.device_id.as_str());
            }
            MembershipEventKind::Add => {
                let entry = latest_add.entry(ev.device_id.as_str()).or_insert(ev.epoch);
                *entry = (*entry).max(ev.epoch);
            }
        }
    }

    latest_add
        .into_keys()
        .filter(|dev| !has_remove.contains(dev))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use secrecy::SecretBox;

    use super::*;
    use crate::storage::Storage;

    fn test_storage(byte: u8) -> Result<Storage> {
        Storage::open_in_memory(&SecretBox::new(Box::new([byte; 32])))
    }

    #[test]
    fn full_mls_xwing_group_and_multi_device_lifecycle() -> Result<()> {
        let s_alice = test_storage(0x11)?;
        let s_bob1 = test_storage(0x22)?;
        let s_charlie = test_storage(0x33)?;
        let s_bob2 = test_storage(0x44)?;

        let p_alice = SubrosaMlsProvider::new(s_alice.connection())?;
        let p_bob1 = SubrosaMlsProvider::new(s_bob1.connection())?;
        let p_charlie = SubrosaMlsProvider::new(s_charlie.connection())?;
        let p_bob2 = SubrosaMlsProvider::new(s_bob2.connection())?;

        let (cred_alice, sig_alice, _) =
            MlsService::generate_identity_and_key_package(&p_alice, b"dev-alice-1")?;
        let (_, sig_bob1, kp_bob1) =
            MlsService::generate_identity_and_key_package(&p_bob1, b"dev-bob-1")?;
        let (_, sig_charlie, kp_charlie) =
            MlsService::generate_identity_and_key_package(&p_charlie, b"dev-charlie-1")?;
        let (_, _sig_bob2, kp_bob2) =
            MlsService::generate_identity_and_key_package(&p_bob2, b"dev-bob-2")?;

        // 1. Alice creates a group (1:1 starts on the exact group model).
        let mut g_alice = MlsService::create_group(&p_alice, &sig_alice, cred_alice, b"conv-001")?;
        let add_bob1 = MlsService::add_members(&p_alice, &mut g_alice, &sig_alice, &[&kp_bob1])?;
        assert_eq!(add_bob1.new_epoch, 1);

        let mut g_bob1 = MlsService::join_from_welcome(&p_bob1, &add_bob1.welcome_bytes)?;
        assert_eq!(
            g_alice.epoch_authenticator().as_slice(),
            g_bob1.epoch_authenticator().as_slice()
        );

        // 2. 1:1 encrypted message exchange under X-Wing TreeKEM.
        let ct1 = MlsService::encrypt_application_message(
            &p_alice,
            &mut g_alice,
            &sig_alice,
            b"hallo bob via xwing",
        )?;
        match MlsService::process_incoming(&p_bob1, &mut g_bob1, &ct1, &|_| true)? {
            ProcessedMlsEvent::ApplicationMessage { plaintext, .. } => {
                assert_eq!(plaintext, b"hallo bob via xwing");
            }
            _ => return Err(SubrosaError::Mls("expected application message".into())),
        }

        // 3. Upgrade seamlessly to 3-person group + Bob's 2nd device (multi-device).
        let add_more =
            MlsService::add_members(&p_alice, &mut g_alice, &sig_alice, &[&kp_charlie, &kp_bob2])?;
        assert_eq!(add_more.new_epoch, 2);

        match MlsService::process_incoming(&p_bob1, &mut g_bob1, &add_more.commit_bytes, &|_| true)?
        {
            ProcessedMlsEvent::CommitApplied { new_epoch, .. } => assert_eq!(new_epoch, 2),
            _ => return Err(SubrosaError::Mls("expected commit".into())),
        }
        let mut g_charlie = MlsService::join_from_welcome(&p_charlie, &add_more.welcome_bytes)?;
        let mut g_bob2 = MlsService::join_from_welcome(&p_bob2, &add_more.welcome_bytes)?;

        let ct_group = MlsService::encrypt_application_message(
            &p_charlie,
            &mut g_charlie,
            &sig_charlie,
            b"welcome all devices",
        )?;
        for (prov, grp) in [
            (&p_alice, &mut g_alice),
            (&p_bob1, &mut g_bob1),
            (&p_bob2, &mut g_bob2),
        ] {
            match MlsService::process_incoming(prov, grp, &ct_group, &|_| true)? {
                ProcessedMlsEvent::ApplicationMessage { plaintext, .. } => {
                    assert_eq!(plaintext, b"welcome all devices");
                }
                _ => return Err(SubrosaError::Mls("expected application message".into())),
            }
        }

        // 4. Revoke Bob's 2nd device -> post-removal message MUST be unreadable by Bob-2!
        let bob2_leaf = MlsService::find_member_leaf_index(&g_alice, b"dev-bob-2")
            .ok_or_else(|| SubrosaError::Mls("missing bob-2 leaf".into()))?;
        let rm_out = MlsService::remove_members(&p_alice, &mut g_alice, &sig_alice, &[bob2_leaf])?;
        assert_eq!(rm_out.new_epoch, 3);

        MlsService::process_incoming(&p_bob1, &mut g_bob1, &rm_out.commit_bytes, &|_| true)?;
        MlsService::process_incoming(&p_charlie, &mut g_charlie, &rm_out.commit_bytes, &|_| true)?;
        MlsService::process_incoming(&p_bob2, &mut g_bob2, &rm_out.commit_bytes, &|_| true)?;

        let post_revoke = MlsService::encrypt_application_message(
            &p_bob1,
            &mut g_bob1,
            &sig_bob1,
            b"secret after revocation",
        )?;
        assert!(
            MlsService::process_incoming(&p_alice, &mut g_alice, &post_revoke, &|_| true).is_ok()
        );
        assert!(
            MlsService::process_incoming(&p_charlie, &mut g_charlie, &post_revoke, &|_| true)
                .is_ok()
        );
        assert!(
            MlsService::process_incoming(&p_bob2, &mut g_bob2, &post_revoke, &|_| true).is_err()
        );

        // 5. PCS self-update rotates epoch cleanly.
        let pcs = MlsService::self_update(&p_bob1, &mut g_bob1, &sig_bob1)?;
        assert_eq!(pcs.new_epoch, 4);
        MlsService::process_incoming(&p_alice, &mut g_alice, &pcs.commit_bytes, &|_| true)?;
        MlsService::process_incoming(&p_charlie, &mut g_charlie, &pcs.commit_bytes, &|_| true)?;
        assert_eq!(
            g_alice.epoch_authenticator().as_slice(),
            g_charlie.epoch_authenticator().as_slice()
        );
        Ok(())
    }

    #[test]
    fn replace_member_atomic_and_fork_rule_work_cleanly() -> Result<()> {
        assert!(MlsService::should_auto_requeue_after_fork(false));
        assert!(!MlsService::should_auto_requeue_after_fork(true));

        let alice_storage = Storage::open_in_memory(&SecretBox::new(Box::new([0x11u8; 32])))?;
        let bob_storage = Storage::open_in_memory(&SecretBox::new(Box::new([0x22u8; 32])))?;
        let alice_new_storage = Storage::open_in_memory(&SecretBox::new(Box::new([0x33u8; 32])))?;

        let p_alice = SubrosaMlsProvider::new(alice_storage.connection())?;
        let p_bob = SubrosaMlsProvider::new(bob_storage.connection())?;
        let p_alice_new = SubrosaMlsProvider::new(alice_new_storage.connection())?;

        let (cred_a, sig_a, _) =
            MlsService::generate_identity_and_key_package(&p_alice, b"dev-alice-1")?;
        let (_, _, kp_b) = MlsService::generate_identity_and_key_package(&p_bob, b"dev-bob-1")?;
        let (_, sig_b, _) = MlsService::generate_identity_and_key_package(&p_bob, b"dev-bob-1")?;
        let (_, _, kp_alice_new) =
            MlsService::generate_identity_and_key_package(&p_alice_new, b"dev-alice-2")?;

        let mut g_alice = MlsService::create_group(&p_alice, &sig_a, cred_a, b"conv-swap")?;
        let add_b = MlsService::add_members(&p_alice, &mut g_alice, &sig_a, &[&kp_b])?;
        let mut g_bob = MlsService::join_from_welcome(&p_bob, &add_b.welcome_bytes)?;

        // Bob atomically replaces Alice's old leaf with Alice's fresh KeyPackage.
        let alice_old_leaf = MlsService::find_member_leaf_index(&g_bob, b"dev-alice-1")
            .ok_or_else(|| SubrosaError::Mls("missing alice old leaf".into()))?;
        let bob_signer = SignatureKeyPair::read(
            p_bob.storage(),
            g_bob
                .own_leaf()
                .ok_or_else(|| SubrosaError::Mls("missing bob own leaf".into()))?
                .signature_key()
                .as_slice(),
            SUBROSA_CIPHERSUITE.signature_algorithm(),
        )
        .unwrap_or(sig_b);

        let swap = MlsService::replace_member_atomic(
            &p_bob,
            &mut g_bob,
            &bob_signer,
            &[alice_old_leaf],
            &kp_alice_new,
        )?;
        let mut g_alice_restored =
            MlsService::join_from_welcome(&p_alice_new, &swap.welcome_bytes)?;
        let msg_bob_after_swap = MlsService::encrypt_application_message(
            &p_bob,
            &mut g_bob,
            &bob_signer,
            b"re-synced seamlessly",
        )?;
        assert!(matches!(
            MlsService::process_incoming(
                &p_alice_new,
                &mut g_alice_restored,
                &msg_bob_after_swap,
                &|_| true
            )?,
            ProcessedMlsEvent::ApplicationMessage { .. }
        ));
        assert!(
            MlsService::process_incoming(&p_alice, &mut g_alice, &msg_bob_after_swap, &|_| true)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn commit_adding_an_unauthorized_leaf_is_rejected_before_merge() -> Result<()> {
        let s_alice = test_storage(0x61)?;
        let s_bob = test_storage(0x62)?;
        let s_carol = test_storage(0x63)?;
        let p_alice = SubrosaMlsProvider::new(s_alice.connection())?;
        let p_bob = SubrosaMlsProvider::new(s_bob.connection())?;
        let p_carol = SubrosaMlsProvider::new(s_carol.connection())?;

        let (cred_alice, sig_alice, _) =
            MlsService::generate_identity_and_key_package(&p_alice, b"dev-alice")?;
        let (_, _, kp_bob) = MlsService::generate_identity_and_key_package(&p_bob, b"dev-bob")?;
        let (_, _, kp_carol) =
            MlsService::generate_identity_and_key_package(&p_carol, b"dev-carol")?;
        let mut g_alice = MlsService::create_group(&p_alice, &sig_alice, cred_alice, b"g-auth")?;
        let add_bob = MlsService::add_members(&p_alice, &mut g_alice, &sig_alice, &[&kp_bob])?;
        let mut g_bob = MlsService::join_from_welcome(&p_bob, &add_bob.welcome_bytes)?;
        let epoch_before = g_bob.epoch().as_u64();

        let add_carol = MlsService::add_members(&p_alice, &mut g_alice, &sig_alice, &[&kp_carol])?;
        let carol_leaf = MlsService::key_package_leaf(&p_bob, &kp_carol)?;
        let deny_carol = |leaf: &ProposedLeaf| leaf != &carol_leaf;
        assert!(
            MlsService::process_incoming(&p_bob, &mut g_bob, &add_carol.commit_bytes, &deny_carol)
                .is_err()
        );
        assert_eq!(g_bob.epoch().as_u64(), epoch_before);
        assert_eq!(g_bob.members().count(), 2);
        Ok(())
    }

    #[test]
    fn commit_cannot_add_a_second_leaf_with_an_existing_member_identity() -> Result<()> {
        let s_alice = test_storage(0x51)?;
        let s_bob = test_storage(0x52)?;
        let s_fake = test_storage(0x53)?;
        let p_alice = SubrosaMlsProvider::new(s_alice.connection())?;
        let p_bob = SubrosaMlsProvider::new(s_bob.connection())?;
        let p_fake = SubrosaMlsProvider::new(s_fake.connection())?;

        let (cred_a, sig_a, _) =
            MlsService::generate_identity_and_key_package(&p_alice, b"dev-alice")?;
        let (_, sig_b, kp_b) = MlsService::generate_identity_and_key_package(&p_bob, b"dev-bob")?;
        // Bob controls a KeyPackage that claims Alice's device identity.
        let (_, _, kp_fake_alice) =
            MlsService::generate_identity_and_key_package(&p_fake, b"dev-alice")?;

        let mut g_alice = MlsService::create_group(&p_alice, &sig_a, cred_a, b"conv-dup")?;
        let add_b = MlsService::add_members(&p_alice, &mut g_alice, &sig_a, &[&kp_b])?;
        let mut g_bob = MlsService::join_from_welcome(&p_bob, &add_b.welcome_bytes)?;

        let rogue = MlsService::add_members(&p_bob, &mut g_bob, &sig_b, &[&kp_fake_alice])?;
        let epoch_before = g_alice.epoch().as_u64();
        assert!(
            MlsService::process_incoming(&p_alice, &mut g_alice, &rogue.commit_bytes, &|_| true)
                .is_err()
        );
        assert_eq!(g_alice.epoch().as_u64(), epoch_before);
        assert_eq!(g_alice.members().count(), 2);
        Ok(())
    }

    #[test]
    fn serverless_commit_tie_breaker_and_fork_resolution_are_deterministic() {
        let c1 = CommitCandidate {
            target_epoch: 5,
            commit_digest: [0x99; 32],
            parent_commit_id: [0x01; 32],
            committer_device_id: "dev-a".into(),
        };
        let c2 = CommitCandidate {
            target_epoch: 5,
            commit_digest: [0x10; 32],
            parent_commit_id: [0x01; 32],
            committer_device_id: "dev-b".into(),
        };
        let pair = [c1.clone(), c2.clone()];
        let winner = select_canonical_commit(&pair);
        assert_eq!(
            winner.map(|c| c.committer_device_id.as_str()),
            Some("dev-b")
        );
        assert_eq!(
            select_canonical_commit(&[c2, c1]).map(|c| c.committer_device_id.as_str()),
            Some("dev-b")
        );

        let devices = vec!["dev-c".into(), "dev-a".into(), "dev-b".into()];
        let l1 = select_pcs_update_leader(b"auth-1", &devices);
        let l2 =
            select_pcs_update_leader(b"auth-1", &["dev-b".into(), "dev-c".into(), "dev-a".into()]);
        assert_eq!(l1, l2);

        assert_eq!(detect_fork(3, b"aaa", 3, b"aaa"), ForkStatus::InSync);
        assert_eq!(detect_fork(3, b"aaa", 3, b"bbb"), ForkStatus::ForkDetected);
        assert_eq!(detect_fork(4, b"aaa", 3, b"bbb"), ForkStatus::LocalAhead);
        assert_eq!(detect_fork(2, b"aaa", 3, b"bbb"), ForkStatus::RemoteAhead);

        let longer = BranchSummary {
            chain_len: 4,
            root_commit_digest: [0xFF; 32],
        };
        let shorter = BranchSummary {
            chain_len: 2,
            root_commit_digest: [0x00; 32],
        };
        assert_eq!(compare_branches(&longer, &shorter), Ordering::Less);

        // Remove-Wins invariant over concurrent Add/Remove across forked branches
        let events = vec![
            MembershipEvent {
                device_id: "dev-alice".into(),
                kind: MembershipEventKind::Add,
                epoch: 1,
            },
            MembershipEvent {
                device_id: "dev-stolen".into(),
                kind: MembershipEventKind::Add,
                epoch: 2,
            },
            MembershipEvent {
                device_id: "dev-stolen".into(),
                kind: MembershipEventKind::Remove,
                epoch: 2,
            },
        ];
        assert_eq!(
            reconcile_membership_remove_wins(&events),
            vec!["dev-alice".to_string()]
        );
    }
}
