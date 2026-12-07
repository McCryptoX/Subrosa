//! Deterministic Serverless MLS Chaos & Partition Simulation Suite.
//!
//! Covers:
//! 1. Tie-breaker, PCS leader election, branch ordering, and Remove-Wins CRDT invariants
//!    across 200 deterministic PRNG seeds (3-8 devices, shuffled permutations).
//! 2. Multi-party PQ `OpenMLS` (`MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87`) split-brain
//!    partitions, fork isolation, Remove-Wins revocation, and safe fork-pause rules.
//! 3. End-to-end 3-party full-mesh `SubrosaEngine` chaos simulation with packet reordering,
//!    temporary drops, duplicate deliveries, and bit-flipped/truncated frame injection.

use std::{
    cmp::Ordering,
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

use secrecy::SecretString;
use subrosa_core::{
    crypto::ENVELOPE_OVERHEAD_LEN,
    engine::SubrosaEngine,
    error::{Result, SubrosaError},
    identity::OneTimeInviteToken,
    keystore::{Argon2Params, Argon2idMasterPasswordProvider},
    mls::{
        BranchSummary, CommitCandidate, ForkStatus, MembershipEvent, MembershipEventKind,
        MlsService, ProcessedMlsEvent, SubrosaMlsProvider, compare_branches, compute_commit_digest,
        detect_fork, reconcile_membership_remove_wins, select_canonical_commit,
        select_pcs_update_leader,
    },
    storage::{OutboundQueueItem, Storage, current_unix_ts},
    transport::{EndpointHandle, InviteStreamReply},
};
use tempfile::tempdir;

fn fetch_test_invite(
    engine: &mut SubrosaEngine,
    endpoint: &EndpointHandle,
) -> Result<OneTimeInviteToken> {
    let token = engine.create_compact_one_time_invite(endpoint, 3600)?;
    let (compact, _, ephemeral, request) =
        SubrosaEngine::prepare_compact_invite_fetch(&token, current_unix_ts())?;
    let InviteStreamReply::Payload(response) = engine.handle_incoming_invite_exchange(&request)?
    else {
        return Err(SubrosaError::Transport("expected invite bundle".into()));
    };
    SubrosaEngine::verify_fetched_invite_response(&compact, &ephemeral, &response)
}

/// Minimal deterministic 64-bit `SplitMix64` PRNG so every chaos failure is reproducible by seed.
struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
        }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        let bound_u64 = u64::try_from(bound.max(1)).unwrap_or(1);
        usize::try_from(self.next_u64() % bound_u64).unwrap_or(0)
    }

    fn next_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&bytes[..len]);
        }
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

fn init_test_engine(
    dir: &std::path::Path,
    name: &str,
    last_char: char,
) -> Result<(SubrosaEngine, EndpointHandle)> {
    let ep_str =
        format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{last_char}.onion");
    let ep = EndpointHandle::parse(&ep_str)?;
    let ks = Argon2idMasterPasswordProvider::new(
        SecretString::from("chaos-pass-12345".to_owned()),
        Argon2Params::fast_for_tests(),
    );
    let engine = SubrosaEngine::open_or_initialize(
        &dir.join("subrosa.db"),
        &dir.join("keystore.salt"),
        &ks,
        name,
        &format!("Mac-{name}"),
        &ep,
    )?;
    Ok((engine, ep))
}

fn deliver_all_due(sender: &SubrosaEngine, peers: &[&SubrosaEngine]) -> Result<usize> {
    let due = sender.storage().list_due_outbound(i64::MAX)?;
    let mut delivered = 0usize;
    for item in &due {
        let mut routed = false;
        if item.target_device_id.starts_with("invite-hop:") {
            for peer in peers {
                if peer.process_incoming_invite_frame(&item.padded_payload)? {
                    routed = true;
                    break;
                }
            }
        } else {
            let sealed = sender.seal_outbound_item_payload(item)?;
            for peer in peers {
                if peer.local_device_id() == item.target_device_id {
                    let _ = peer.process_incoming_wire_frame(&sealed)?;
                    routed = true;
                    break;
                }
            }
        }
        assert!(
            routed,
            "unroutable outbound target_device_id={} kind={}",
            item.target_device_id, item.envelope_kind
        );
        let now = unix_now();
        sender
            .storage()
            .update_outbound_state(&item.queue_id, "acked", 1, now, None, now)?;
        if let Some(ref msg_id) = item.related_message_id {
            sender.storage().mark_message_delivered(msg_id, now)?;
        }
        delivered += 1;
    }
    Ok(delivered)
}

#[test]
#[allow(clippy::too_many_lines)]
fn chaos_tie_breaker_leader_and_branch_invariants_200_seeds() -> Result<()> {
    for seed in 1_u64..=200 {
        let mut rng = DeterministicRng::new(seed);
        let device_count = 3 + rng.next_usize(6); // 3..=8 devices
        let devices: Vec<String> = (0..device_count)
            .map(|idx| format!("dev-node-{idx}"))
            .collect();

        // 1. Canonical commit tie-breaker permutation invariance & global minimum check.
        let mut candidates = Vec::with_capacity(device_count);
        for dev in &devices {
            let mut raw_commit = [0u8; 64];
            rng.next_bytes(&mut raw_commit);
            let mut parent_id = [0u8; 32];
            rng.next_bytes(&mut parent_id);
            candidates.push(CommitCandidate {
                target_epoch: 1 + (rng.next_u64() % 8),
                commit_digest: compute_commit_digest(&raw_commit),
                parent_commit_id: parent_id,
                committer_device_id: dev.clone(),
            });
        }
        let baseline_winner = select_canonical_commit(&candidates)
            .ok_or_else(|| SubrosaError::Mls("expected canonical commit winner".into()))?
            .clone();
        for cand in &candidates {
            assert!(
                (baseline_winner.target_epoch, baseline_winner.commit_digest)
                    <= (cand.target_epoch, cand.commit_digest)
            );
        }
        let mut permuted = candidates.clone();
        for _ in 0..5 {
            rng.shuffle(&mut permuted);
            let perm_winner = select_canonical_commit(&permuted)
                .ok_or_else(|| SubrosaError::Mls("missing permuted commit winner".into()))?;
            assert_eq!(perm_winner, &baseline_winner);
        }

        // 2. PCS leader election determinism across shuffled/duplicated member lists.
        let mut auth = [0u8; 32];
        rng.next_bytes(&mut auth);
        let mut leader_list = devices.clone();
        leader_list.push(devices[0].clone());
        let leader = select_pcs_update_leader(&auth, &leader_list)
            .ok_or_else(|| SubrosaError::Mls("missing pcs update leader".into()))?;
        assert!(devices.contains(&leader));
        for _ in 0..5 {
            rng.shuffle(&mut leader_list);
            assert_eq!(
                select_pcs_update_leader(&auth, &leader_list).as_deref(),
                Some(leader.as_str())
            );
        }

        // 3. Branch ordering strict weak order laws (reflexivity, antisymmetry, transitivity).
        let mut branches = Vec::with_capacity(3);
        for _ in 0..3 {
            let mut root_digest = [0u8; 32];
            rng.next_bytes(&mut root_digest);
            branches.push(BranchSummary {
                chain_len: 1 + (rng.next_u64() % 12),
                root_commit_digest: root_digest,
            });
        }
        for b in &branches {
            assert_eq!(compare_branches(b, b), Ordering::Equal);
        }
        for i in 0..3 {
            for j in 0..3 {
                let ab = compare_branches(&branches[i], &branches[j]);
                let ba = compare_branches(&branches[j], &branches[i]);
                assert_eq!(ab, ba.reverse());
                if branches[i].chain_len > branches[j].chain_len {
                    assert_eq!(ab, Ordering::Less);
                }
            }
        }
        branches.sort_by(compare_branches);
        assert_ne!(
            compare_branches(&branches[0], &branches[2]),
            Ordering::Greater
        );

        // 4. Remove-Wins CRDT membership reconciliation invariance.
        let ev_count = 6 + rng.next_usize(15);
        let mut events = Vec::with_capacity(ev_count);
        let mut expected_added = BTreeSet::new();
        let mut expected_removed = BTreeSet::new();
        for _ in 0..ev_count {
            let dev = devices[rng.next_usize(devices.len())].clone();
            let kind = if rng.next_u64().is_multiple_of(3) {
                expected_removed.insert(dev.clone());
                MembershipEventKind::Remove
            } else {
                expected_added.insert(dev.clone());
                MembershipEventKind::Add
            };
            events.push(MembershipEvent {
                device_id: dev,
                kind,
                epoch: 1 + (rng.next_u64() % 10),
            });
        }
        let baseline_members = reconcile_membership_remove_wins(&events);
        for dev in &expected_removed {
            assert!(!baseline_members.contains(dev));
        }
        for dev in &expected_added {
            if !expected_removed.contains(dev) {
                assert!(baseline_members.contains(dev));
            }
        }
        let mut ev_perm = events.clone();
        for _ in 0..5 {
            rng.shuffle(&mut ev_perm);
            assert_eq!(reconcile_membership_remove_wins(&ev_perm), baseline_members);
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn chaos_multi_party_mls_split_brain_and_remove_wins() -> Result<()> {
    for seed in 1_u64..=12 {
        let s_a = Storage::open_in_memory(&secrecy::SecretBox::new(Box::new([0x11; 32])))?;
        let s_b = Storage::open_in_memory(&secrecy::SecretBox::new(Box::new([0x22; 32])))?;
        let s_c = Storage::open_in_memory(&secrecy::SecretBox::new(Box::new([0x33; 32])))?;
        let s_d = Storage::open_in_memory(&secrecy::SecretBox::new(Box::new([0x44; 32])))?;

        let p_a = SubrosaMlsProvider::new(s_a.connection())?;
        let p_b = SubrosaMlsProvider::new(s_b.connection())?;
        let p_c = SubrosaMlsProvider::new(s_c.connection())?;
        let p_d = SubrosaMlsProvider::new(s_d.connection())?;

        let (cred_a, sig_a, _) = MlsService::generate_identity_and_key_package(&p_a, b"dev-alice")?;
        let (_, sig_b, kp_b) = MlsService::generate_identity_and_key_package(&p_b, b"dev-bob")?;
        let (_, sig_c, kp_c) = MlsService::generate_identity_and_key_package(&p_c, b"dev-carol")?;
        let (_, _sig_d, kp_d) = MlsService::generate_identity_and_key_package(&p_d, b"dev-dave")?;

        let group_id = format!("chaos-conv-{seed}");
        let mut g_a = MlsService::create_group(&p_a, &sig_a, cred_a, group_id.as_bytes())?;
        let add_all = MlsService::add_members(&p_a, &mut g_a, &sig_a, &[&kp_b, &kp_c, &kp_d])?;
        let mut g_b = MlsService::join_from_welcome(&p_b, &add_all.welcome_bytes)?;
        let mut g_c = MlsService::join_from_welcome(&p_c, &add_all.welcome_bytes)?;
        let mut g_d = MlsService::join_from_welcome(&p_d, &add_all.welcome_bytes)?;

        let shared_auth = g_a.epoch_authenticator().as_slice().to_vec();
        assert_eq!(g_b.epoch_authenticator().as_slice(), shared_auth.as_slice());
        assert_eq!(g_c.epoch_authenticator().as_slice(), shared_auth.as_slice());
        assert_eq!(g_d.epoch_authenticator().as_slice(), shared_auth.as_slice());

        // Partition: Island 1 = {Alice, Bob}, Island 2 = {Carol, Dave}.
        let membership_changed = seed.is_multiple_of(2);
        let commit_island_1 = if membership_changed {
            let dave_leaf = MlsService::find_member_leaf_index(&g_a, b"dev-dave")
                .ok_or_else(|| SubrosaError::Mls("missing dave leaf".into()))?;
            MlsService::remove_members(&p_a, &mut g_a, &sig_a, &[dave_leaf])?
        } else {
            MlsService::self_update(&p_a, &mut g_a, &sig_a)?
        };
        assert_eq!(commit_island_1.new_epoch, 2);
        MlsService::process_incoming(&p_b, &mut g_b, &commit_island_1.commit_bytes, &|_| true)?;

        // Island 2 commits concurrently at the exact same parent epoch!
        let commit_island_2 = MlsService::self_update(&p_c, &mut g_c, &sig_c)?;
        assert_eq!(commit_island_2.new_epoch, 2);
        MlsService::process_incoming(&p_d, &mut g_d, &commit_island_2.commit_bytes, &|_| true)?;

        // Fork MUST be detected between the two islands even though both are at epoch 2.
        assert_eq!(
            detect_fork(
                g_a.epoch().as_u64(),
                g_a.epoch_authenticator().as_slice(),
                g_c.epoch().as_u64(),
                g_c.epoch_authenticator().as_slice(),
            ),
            ForkStatus::ForkDetected
        );

        // Messages encrypted on Island 1 MUST NOT decrypt on Island 2 and vice versa.
        let ct_1 = MlsService::encrypt_application_message(&p_b, &mut g_b, &sig_b, b"island-1")?;
        let ct_2 = MlsService::encrypt_application_message(&p_c, &mut g_c, &sig_c, b"island-2")?;
        assert!(matches!(
            MlsService::process_incoming(&p_a, &mut g_a, &ct_1, &|_| true)?,
            ProcessedMlsEvent::ApplicationMessage { .. }
        ));
        assert!(MlsService::process_incoming(&p_c, &mut g_c, &ct_1, &|_| true).is_err());
        assert!(MlsService::process_incoming(&p_d, &mut g_d, &ct_1, &|_| true).is_err());
        assert!(MlsService::process_incoming(&p_a, &mut g_a, &ct_2, &|_| true).is_err());
        assert!(MlsService::process_incoming(&p_b, &mut g_b, &ct_2, &|_| true).is_err());

        // Tie-breaker order independence on the two competing epoch-2 commits.
        let cand_1 = CommitCandidate {
            target_epoch: commit_island_1.new_epoch,
            commit_digest: compute_commit_digest(&commit_island_1.commit_bytes),
            parent_commit_id: [0x01; 32],
            committer_device_id: "dev-alice".into(),
        };
        let cand_2 = CommitCandidate {
            target_epoch: commit_island_2.new_epoch,
            commit_digest: compute_commit_digest(&commit_island_2.commit_bytes),
            parent_commit_id: [0x01; 32],
            committer_device_id: "dev-carol".into(),
        };
        assert_eq!(
            select_canonical_commit(&[cand_1.clone(), cand_2.clone()]),
            select_canonical_commit(&[cand_2, cand_1])
        );

        // Enforce safe auto-requeue & Remove-Wins policy.
        assert_eq!(
            MlsService::should_auto_requeue_after_fork(membership_changed),
            !membership_changed
        );
        if membership_changed {
            let reconciled = reconcile_membership_remove_wins(&[
                MembershipEvent {
                    device_id: "dev-alice".into(),
                    kind: MembershipEventKind::Add,
                    epoch: 1,
                },
                MembershipEvent {
                    device_id: "dev-bob".into(),
                    kind: MembershipEventKind::Add,
                    epoch: 1,
                },
                MembershipEvent {
                    device_id: "dev-carol".into(),
                    kind: MembershipEventKind::Add,
                    epoch: 1,
                },
                MembershipEvent {
                    device_id: "dev-dave".into(),
                    kind: MembershipEventKind::Add,
                    epoch: 2,
                },
                MembershipEvent {
                    device_id: "dev-dave".into(),
                    kind: MembershipEventKind::Remove,
                    epoch: 2,
                },
            ]);
            assert!(!reconciled.contains(&"dev-dave".to_owned()));
            assert!(reconciled.contains(&"dev-alice".to_owned()));
            assert!(reconciled.contains(&"dev-bob".to_owned()));
            assert!(reconciled.contains(&"dev-carol".to_owned()));
        }
    }
    Ok(())
}

#[test]
fn mls_epochs_converge_after_seeded_partitions_and_delayed_commits() -> Result<()> {
    for seed in 1_u64..=12 {
        let mut rng = DeterministicRng::new(seed);
        let stores = [0x51, 0x52, 0x53, 0x54]
            .map(|byte| Storage::open_in_memory(&secrecy::SecretBox::new(Box::new([byte; 32]))));
        let [a, b, c, d] = stores;
        let (a, b, c, d) = (a?, b?, c?, d?);
        let sender = SubrosaMlsProvider::new(a.connection())?;
        let receivers = [b.connection(), c.connection(), d.connection()]
            .into_iter()
            .map(SubrosaMlsProvider::new)
            .collect::<Result<Vec<_>>>()?;
        let (credential, signer, _) =
            MlsService::generate_identity_and_key_package(&sender, b"dev-sender")?;
        let mut packages = Vec::new();
        for (index, receiver) in receivers.iter().enumerate() {
            let device = format!("dev-receiver-{index}");
            let (_, _, package) =
                MlsService::generate_identity_and_key_package(receiver, device.as_bytes())?;
            packages.push(package);
        }
        let package_refs = packages.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let mut head = MlsService::create_group(&sender, &signer, credential, &seed.to_be_bytes())?;
        let initial = MlsService::add_members(&sender, &mut head, &signer, &package_refs)?;
        let mut groups = receivers
            .iter()
            .map(|receiver| MlsService::join_from_welcome(receiver, &initial.welcome_bytes))
            .collect::<Result<Vec<_>>>()?;

        let isolated = rng.next_usize(groups.len());
        let mut commits = Vec::new();
        let mut delayed = Vec::new();
        let mut next = vec![0; groups.len()];
        for index in 0..(2 + rng.next_usize(4)) {
            let commit = MlsService::self_update(&sender, &mut head, &signer)?;
            for (peer, (receiver, group)) in receivers.iter().zip(&mut groups).enumerate() {
                if peer == isolated || next[peer] != index || rng.next_usize(3) == 0 {
                    delayed.push((peer, index));
                } else {
                    MlsService::process_incoming(receiver, group, &commit.commit_bytes, &|_| true)?;
                    next[peer] += 1;
                }
            }
            commits.push(commit);
        }
        assert!(groups[isolated].epoch() < head.epoch(), "seed {seed}");

        // Heal the partition with a shuffled delivery schedule. Premature commits are retried.
        rng.shuffle(&mut delayed);
        while !delayed.is_empty() {
            let before = delayed.len();
            let mut retry = Vec::new();
            for (peer, index) in delayed {
                let result = MlsService::process_incoming(
                    &receivers[peer],
                    &mut groups[peer],
                    &commits[index].commit_bytes,
                    &|_| true,
                );
                if index == next[peer] {
                    assert!(
                        matches!(result?, ProcessedMlsEvent::CommitApplied { .. }),
                        "seed {seed}"
                    );
                    next[peer] += 1;
                } else {
                    assert!(result.is_err(), "seed {seed}, peer {peer}, commit {index}");
                    retry.push((peer, index));
                }
            }
            assert!(
                retry.len() < before,
                "seed {seed}: no progress after partition healed"
            );
            delayed = retry;
        }

        let ciphertext = MlsService::encrypt_application_message(
            &sender,
            &mut head,
            &signer,
            b"after partition",
        )?;
        for (receiver, group) in receivers.iter().zip(&mut groups) {
            assert_eq!(group.epoch(), head.epoch(), "seed {seed}");
            assert_eq!(
                group.epoch_authenticator().as_slice(),
                head.epoch_authenticator().as_slice(),
                "seed {seed}",
            );
            assert!(matches!(
                MlsService::process_incoming(receiver, group, &ciphertext, &|_| true)?,
                ProcessedMlsEvent::ApplicationMessage { plaintext, .. }
                    if plaintext == b"after partition"
            ));
        }
    }
    Ok(())
}

#[derive(Clone)]
struct InFlightFrame {
    sender_idx: usize,
    item: OutboundQueueItem,
}

#[test]
#[allow(clippy::too_many_lines)]
fn chaos_engine_three_party_reorder_drop_duplicate_and_corrupt_frames() -> Result<()> {
    for seed in 1_u64..=8 {
        let mut rng = DeterministicRng::new(seed.wrapping_mul(17));
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_c = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (mut carol, ep_c) = init_test_engine(dir_c.path(), "Carol", 'c')?;

        let inv_b = fetch_test_invite(&mut bob, &ep_b)?;
        let inv_c = fetch_test_invite(&mut carol, &ep_c)?;
        let (conv_id, member_count) =
            alice.create_group_from_invites("ChaosMesh", vec![inv_b, inv_c])?;
        assert_eq!(member_count, 3);
        assert_eq!(deliver_all_due(&alice, &[&bob, &carol])?, 2);

        let nodes = [&alice, &bob, &carol];
        let mut sent_per_sender: [Vec<String>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut in_flight: Vec<InFlightFrame> = Vec::new();
        let mut already_queued_ids: BTreeSet<String> = BTreeSet::new();

        for round in 0_usize..4 {
            // Each peer queues 1..=2 messages in this round.
            for (sender_idx, node) in nodes.iter().enumerate() {
                let burst = 1 + rng.next_usize(2);
                for msg_num in 0..burst {
                    let body = format!("msg-s{seed}-r{round}-p{sender_idx}-{msg_num}");
                    let _ = node.queue_text_message(&conv_id, &body)?;
                    sent_per_sender[sender_idx].push(body);
                }
                for mut item in node.storage().list_due_outbound(i64::MAX)? {
                    if already_queued_ids.insert(item.queue_id.clone()) {
                        item.padded_payload = node.seal_outbound_item_payload(&item)?;
                        in_flight.push(InFlightFrame { sender_idx, item });
                    }
                }
            }

            // Reorder all frames currently in flight across the anonymous mesh.
            rng.shuffle(&mut in_flight);
            let mut delayed: Vec<InFlightFrame> = Vec::new();

            for (idx, frame) in in_flight.drain(..).enumerate() {
                // Hold back ~30% as temporary network drops until a later round.
                if (idx + rng.next_usize(10)).is_multiple_of(3) {
                    delayed.push(frame);
                    continue;
                }

                let sender = nodes[frame.sender_idx];
                let target = nodes
                    .iter()
                    .copied()
                    .find(|n| n.local_device_id() == frame.item.target_device_id)
                    .ok_or_else(|| SubrosaError::Storage("unknown target device".into()))?;

                // First delivery must succeed.
                let _ = target.process_incoming_wire_frame(&frame.item.padded_payload)?;

                // Inject duplicate delivery (~40%): must not panic or duplicate messages.
                if rng.next_usize(5) < 2 {
                    let _dup_res = target.process_incoming_wire_frame(&frame.item.padded_payload);
                }

                // Inject corrupted and truncated wire frames once per round: must fail cleanly.
                if idx == 0 && frame.item.padded_payload.len() > ENVELOPE_OVERHEAD_LEN {
                    let mut tampered = frame.item.padded_payload.clone();
                    tampered[ENVELOPE_OVERHEAD_LEN] ^= 0x5A;
                    assert!(target.process_incoming_wire_frame(&tampered).is_err());

                    let truncated = &frame.item.padded_payload[..ENVELOPE_OVERHEAD_LEN - 1];
                    assert!(target.process_incoming_wire_frame(truncated).is_err());
                }

                let now = unix_now();
                sender.storage().update_outbound_state(
                    &frame.item.queue_id,
                    "acked",
                    1,
                    now,
                    None,
                    now,
                )?;
                if let Some(ref msg_id) = frame.item.related_message_id {
                    sender.storage().mark_message_delivered(msg_id, now)?;
                }
            }

            in_flight = delayed;
        }

        // Drain all remaining delayed frames in shuffled order.
        rng.shuffle(&mut in_flight);
        for frame in in_flight {
            let sender = nodes[frame.sender_idx];
            let target = nodes
                .iter()
                .copied()
                .find(|n| n.local_device_id() == frame.item.target_device_id)
                .ok_or_else(|| SubrosaError::Storage("unknown target device".into()))?;
            let _ = target.process_incoming_wire_frame(&frame.item.padded_payload)?;
            let now = unix_now();
            sender.storage().update_outbound_state(
                &frame.item.queue_id,
                "acked",
                1,
                now,
                None,
                now,
            )?;
            if let Some(ref msg_id) = frame.item.related_message_id {
                sender.storage().mark_message_delivered(msg_id, now)?;
            }
        }

        // Verify zero lost messages and zero duplicated plaintext rows on every peer.
        let total_expected: usize = sent_per_sender.iter().map(Vec::len).sum();
        for (peer_idx, node) in nodes.iter().enumerate() {
            assert_eq!(node.storage().count_pending_outbound()?, 0);
            let stored: Vec<String> = node
                .storage()
                .list_messages(&conv_id)?
                .into_iter()
                .filter(|m| m.delivery_status != "system_notice")
                .map(|m| m.body_text)
                .collect();
            let unique: BTreeSet<&str> = stored.iter().map(String::as_str).collect();
            assert_eq!(
                stored.len(),
                total_expected,
                "seed={seed} peer={peer_idx} message count mismatch"
            );
            assert_eq!(unique.len(), total_expected);
            for sender_msgs in &sent_per_sender {
                for expected_body in sender_msgs {
                    assert!(
                        unique.contains(expected_body.as_str()),
                        "seed={seed} peer={peer_idx} missing {expected_body}"
                    );
                }
            }
        }

        // Post-chaos liveness check: all 3 MLS ratchets remain cleanly synchronized.
        let tail = format!("post-chaos-ok-{seed}");
        let _ = alice.queue_text_message(&conv_id, &tail)?;
        assert_eq!(deliver_all_due(&alice, &[&bob, &carol])?, 2);
        for peer in [&bob, &carol] {
            assert!(
                peer.storage()
                    .list_messages(&conv_id)?
                    .iter()
                    .any(|m| m.body_text == tail)
            );
        }

        assert_ne!(tail, "");
    }
    Ok(())
}

fn deliver_targeted_only(
    sender: &SubrosaEngine,
    recipient: &SubrosaEngine,
    envelope_filter: Option<&str>,
) -> Result<usize> {
    let due = sender.storage().list_due_outbound(i64::MAX)?;
    let mut count = 0usize;
    for item in &due {
        if let Some(kind) = envelope_filter
            && item.envelope_kind != kind
        {
            continue;
        }
        let delivered = if item.target_device_id.starts_with("invite-hop:") {
            recipient.process_incoming_invite_frame(&item.padded_payload)?
        } else if item.target_device_id == recipient.local_device_id() {
            let sealed = sender.seal_outbound_item_payload(item)?;
            let _ = recipient.process_incoming_wire_frame(&sealed)?;
            true
        } else {
            false
        };
        if delivered {
            let now = unix_now();
            sender
                .storage()
                .update_outbound_state(&item.queue_id, "acked", 1, now, None, now)?;
            if let Some(ref msg_id) = item.related_message_id {
                sender.storage().mark_message_delivered(msg_id, now)?;
            }
            count += 1;
        }
    }
    Ok(count)
}

#[test]
#[allow(clippy::too_many_lines)]
fn chaos_delayed_commits_long_offline_queues_and_paused_membership_bursts() -> Result<()> {
    for seed in 1_u64..=4 {
        let mut rng = DeterministicRng::new(seed.wrapping_mul(101));
        let dir_a = tempdir()?;
        let dir_b = tempdir()?;
        let dir_c = tempdir()?;
        let dir_d = tempdir()?;
        let (mut alice, _ep_a) = init_test_engine(dir_a.path(), "Alice", 'a')?;
        let (mut bob, ep_b) = init_test_engine(dir_b.path(), "Bob", 'b')?;
        let (mut carol, ep_c) = init_test_engine(dir_c.path(), "Carol", 'c')?;
        let (mut dave, ep_d) = init_test_engine(dir_d.path(), "Dave", 'd')?;

        let inv_b = fetch_test_invite(&mut bob, &ep_b)?;
        let inv_c = fetch_test_invite(&mut carol, &ep_c)?;
        let (conv_id, _) = alice.create_group_from_invites("AsyncOps", vec![inv_b, inv_c])?;
        assert_eq!(deliver_all_due(&alice, &[&bob, &carol])?, 2);

        // 1. Long offline queue: Bob goes completely offline while Alice & Carol exchange 20 messages.
        let mut offline_bodies = Vec::new();
        for idx in 0_usize..10 {
            let m_a = format!("offline-a-{seed}-{idx}");
            let m_c = format!("offline-c-{seed}-{idx}");
            let _ = alice.queue_text_message(&conv_id, &m_a)?;
            let _ = carol.queue_text_message(&conv_id, &m_c)?;
            offline_bodies.push(m_a);
            offline_bodies.push(m_c);
            // Alice <-> Carol deliver immediately; copies for offline Bob stay pending!
            assert_eq!(deliver_targeted_only(&alice, &carol, None)?, 1);
            assert_eq!(deliver_targeted_only(&carol, &alice, None)?, 1);
        }
        assert_eq!(alice.storage().count_pending_outbound()?, 10);
        assert_eq!(carol.storage().count_pending_outbound()?, 10);

        // 2. Concurrent unsent drafts on Carol right before membership changes!
        let draft_keep = carol.queue_text_message(&conv_id, "Carol-Draft-Freigeben")?;
        let draft_drop = carol.queue_text_message(&conv_id, "Carol-Draft-Verwerfen")?;

        // 3. Alice adds Dave (epoch 1 -> 2), delivering InviteAccept to Dave FIRST while
        //    Alice's Commit to Bob & Carol is delayed on slow circuits!
        let inv_d = fetch_test_invite(&mut dave, &ep_d)?;
        let _ = alice.add_member_to_group_by_invite(&conv_id, inv_d)?;
        assert_eq!(
            deliver_targeted_only(&alice, &dave, Some("invite_accept"))?,
            1
        );

        // Dave (already at epoch 2!) immediately bursts 3 messages that overtake Alice's Commit
        // and arrive at Carol & Bob while Carol & Bob are STILL at epoch 1!
        for burst_idx in 0_usize..3 {
            let _ = dave.queue_text_message(&conv_id, &format!("dave-early-{seed}-{burst_idx}"))?;
        }
        let dave_due = dave.storage().list_due_outbound(i64::MAX)?;
        assert_eq!(dave_due.len(), 9); // 3 messages x 3 peers
        for item in &dave_due {
            if item.target_device_id == carol.local_device_id() {
                let sealed = dave.seal_outbound_item_payload(item)?;
                // Overtaking epoch-2 frame MUST return Err (`RemoteAhead`) without poisoning state!
                assert!(carol.process_incoming_wire_frame(&sealed).is_err());
                let c_conv = carol
                    .storage()
                    .get_conversation(&conv_id)?
                    .ok_or_else(|| SubrosaError::Storage("missing carol conv".into()))?;
                assert_ne!(c_conv.state, "fork_detected");
            }
        }

        // 4. Delayed Commit from Alice now lands on Carol and Bob (advancing both to epoch 2).
        assert_eq!(deliver_targeted_only(&alice, &carol, Some("commit"))?, 1);
        assert_eq!(deliver_targeted_only(&alice, &bob, Some("commit"))?, 1);

        // Carol's 2 completely unsent `queued` drafts MUST now be paused (`paused_membership_changed`)
        // while Carol's 10 partially-delivered messages (`delivery_status == 'sent'`) remain intact!
        let c_keep = carol
            .storage()
            .get_message(&draft_keep)?
            .ok_or_else(|| SubrosaError::Storage("missing keep draft".into()))?;
        let c_drop = carol
            .storage()
            .get_message(&draft_drop)?
            .ok_or_else(|| SubrosaError::Storage("missing drop draft".into()))?;
        assert_eq!(c_keep.delivery_status, "paused_membership_changed");
        assert_eq!(c_drop.delivery_status, "paused_membership_changed");
        assert_eq!(carol.storage().count_pending_outbound()?, 10);

        // 5. Bob comes back online AFTER advancing to epoch 2, and receives all 20 prior-epoch
        //    offline-queued messages in shuffled order (`MLS_MAX_PAST_EPOCHS` decrypts epoch 1 cleanly!).
        let mut bob_backlog: Vec<(usize, OutboundQueueItem)> = Vec::new();
        for item in alice.storage().list_due_outbound(i64::MAX)? {
            if item.target_device_id == bob.local_device_id() {
                bob_backlog.push((0, item));
            }
        }
        for item in carol.storage().list_due_outbound(i64::MAX)? {
            if item.target_device_id == bob.local_device_id() {
                bob_backlog.push((2, item));
            }
        }
        assert_eq!(bob_backlog.len(), 20);
        rng.shuffle(&mut bob_backlog);
        for (s_idx, item) in bob_backlog {
            let s_eng = if s_idx == 0 { &alice } else { &carol };
            let sealed = s_eng.seal_outbound_item_payload(&item)?;
            let _ = bob.process_incoming_wire_frame(&sealed)?;
            let now = unix_now();
            s_eng
                .storage()
                .update_outbound_state(&item.queue_id, "acked", 1, now, None, now)?;
        }

        // 6. Dave's retried epoch-2 burst now succeeds across all 3 peers!
        assert_eq!(deliver_all_due(&dave, &[&alice, &bob, &carol])?, 9);

        // 7. Carol approves `draft_keep` (re-encrypted under epoch 2 -> reaches Dave too!)
        //    and discards `draft_drop`.
        carol.resolve_paused_message(&draft_keep, true)?;
        carol.resolve_paused_message(&draft_drop, false)?;
        assert!(carol.storage().get_message(&draft_drop)?.is_none());
        assert_eq!(deliver_all_due(&carol, &[&alice, &bob, &dave])?, 3);

        let bob_texts: BTreeSet<String> = bob
            .storage()
            .list_messages(&conv_id)?
            .into_iter()
            .map(|m| m.body_text)
            .collect();
        for expected in &offline_bodies {
            assert!(bob_texts.contains(expected));
        }
        assert!(bob_texts.contains("Carol-Draft-Freigeben"));
        assert!(!bob_texts.contains("Carol-Draft-Verwerfen"));

        let dave_texts: BTreeSet<String> = dave
            .storage()
            .list_messages(&conv_id)?
            .into_iter()
            .map(|m| m.body_text)
            .collect();
        // Dave joined at epoch 2: receives the approved re-encrypted draft, NOT pre-join epoch-1 texts!
        assert!(dave_texts.contains("Carol-Draft-Freigeben"));
        assert!(!dave_texts.contains("Carol-Draft-Verwerfen"));
        assert!(!dave_texts.contains(&offline_bodies[0]));
    }
    Ok(())
}
