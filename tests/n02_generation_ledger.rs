//! P1 (N-02): Generation & Environment Manifest Audit Digest Chain Binding tests.

use factory_gate::{
    BootstrapKey, CampaignConfig, FactoryGate, GenerationBinding, GenerationError,
    GenerationEventType, IsolationProfile,
};

const SAMPLE_ENV_SHA: &str =
    "39ebbc6e20339b7afa3bec18b1b6409a7382989a20263a72732722722c19e0a2";
const SAMPLE_ENV_SHA_2: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn test_config() -> CampaignConfig {
    CampaignConfig {
        campaign_id: "camp-n02".into(),
        principal: "supervisor".into(),
        budget_micro_usd: 1_000_000,
        tasks_cap: 100,
        wall_deadline_unix: 2_000_000_000,
        read_tokens_cap: 1_000_000,
        lease_ttl_secs: 300,
        run_id_issuance_cap: 100,
        max_clock_advance_secs: 300,
        max_quiet_reissues: 3,
        hold_queue_cap: 100,
        hold_per_reason_cap: 100,
        hold_reason_code_cap: 100,
        capability_ttl_max_secs: 300,
        dust_est_threshold_micro_usd: 1_000,
        dust_tasks_cap: 100,
        max_escalations_per_campaign: 10,
        initial_human_gate_key: BootstrapKey::from_seed_material("hg-1", b"n02-test-seed"),
    }
}

fn test_gate() -> FactoryGate {
    FactoryGate::try_new(test_config()).expect("gate init")
}

#[test]
fn n02_full_generation_lifecycle_and_chain_verification() {
    let mut gate = test_gate();

    let seq1 = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: false,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenActivate,
            },
            [1u8; 32],
        )
        .expect("activate gen-001");

    let seq2 = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenBootAllow,
            },
            [2u8; 32],
        )
        .expect("boot allow gen-001");

    let seq3 = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenExecVerdict,
            },
            [3u8; 32],
        )
        .expect("exec verdict gen-001");

    let seq4 = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-002".into(),
                previous_generation_id: Some("gen-001".into()),
                environment_manifest_sha256: SAMPLE_ENV_SHA_2.into(),
                boot_eligible: false,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenBootHold,
            },
            [4u8; 32],
        )
        .expect("boot hold gen-002");

    let seq5 = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: Some("gen-002".into()),
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenRollback,
            },
            [5u8; 32],
        )
        .expect("rollback to gen-001");

    assert_eq!((seq1, seq2, seq3, seq4, seq5), (1, 2, 3, 4, 5));
    assert!(gate.verify_chain());
    assert!(gate.verify_ledger_chain());
    assert_eq!(
        gate.ledger()[2]
            .generation
            .as_ref()
            .expect("binding")
            .environment_manifest_sha256,
        SAMPLE_ENV_SHA
    );
}

#[test]
fn n02_fail_closed_rejections() {
    let mut gate = test_gate();

    let err = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: false,
                isolation_profile: IsolationProfile::LinuxNs,
                event_type: GenerationEventType::GenBootAllow,
            },
            [0u8; 32],
        )
        .unwrap_err();
    assert_eq!(err, GenerationError::BootNotEligibleForExecution);

    let err = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: false,
                isolation_profile: IsolationProfile::LinuxNs,
                event_type: GenerationEventType::GenExecVerdict,
            },
            [0u8; 32],
        )
        .unwrap_err();
    assert_eq!(err, GenerationError::BootNotEligibleForExecution);

    let err = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenBootHold,
            },
            [0u8; 32],
        )
        .unwrap_err();
    assert_eq!(err, GenerationError::BootEligibleOnHold);

    let err = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: Some("gen-001".into()),
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenRollback,
            },
            [0u8; 32],
        )
        .unwrap_err();
    assert_eq!(err, GenerationError::RollbackRequiresDistinctPrevious);

    let err = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "gen-001".into(),
                previous_generation_id: None,
                environment_manifest_sha256: "ABCD".into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenBootAllow,
            },
            [0u8; 32],
        )
        .unwrap_err();
    assert_eq!(err, GenerationError::InvalidManifestSha256);

    let err = gate
        .record_generation_event(
            GenerationBinding {
                generation_id: "../escape".into(),
                previous_generation_id: None,
                environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
                boot_eligible: true,
                isolation_profile: IsolationProfile::WindowsAclJob,
                event_type: GenerationEventType::GenBootAllow,
            },
            [0u8; 32],
        )
        .unwrap_err();
    assert_eq!(err, GenerationError::InvalidGenerationId);

    assert_eq!(gate.ledger().len(), 1);
    assert!(gate.verify_chain());
}

#[test]
fn n02_persistence_roundtrip_and_tamper_detection() {
    let dir = std::env::temp_dir().join("yr_n02_persist_test");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("gate_n02.bin");
    let _ = std::fs::remove_file(&path);

    let mut gate = FactoryGate::try_new_with_store(test_config(), &path).expect("store init");
    gate.record_generation_event(
        GenerationBinding {
            generation_id: "gen-001".into(),
            previous_generation_id: None,
            environment_manifest_sha256: SAMPLE_ENV_SHA.into(),
            boot_eligible: true,
            isolation_profile: IsolationProfile::WindowsAclJob,
            event_type: GenerationEventType::GenBootAllow,
        },
        [9u8; 32],
    )
    .expect("record");

    let checkpoint = gate.export_checkpoint();
    drop(gate);

    let loaded = FactoryGate::open_from_store(&path, Some(&checkpoint)).expect("load");
    assert!(loaded.verify_chain());
    assert!(loaded.verify_ledger_chain());
    assert_eq!(loaded.ledger().len(), 2);
    let g = loaded.ledger()[1].generation.as_ref().expect("gen");
    assert_eq!(g.generation_id, "gen-001");
    assert_eq!(g.environment_manifest_sha256, SAMPLE_ENV_SHA);
    assert!(g.boot_eligible);
    assert_eq!(g.isolation_profile, IsolationProfile::WindowsAclJob);
    assert_eq!(g.event_type, GenerationEventType::GenBootAllow);

    // Flip 1 byte in persisted file -> fail-closed load rejection
    let mut raw = std::fs::read(&path).expect("read");
    let mid = raw.len() / 2;
    raw[mid] ^= 0x01;
    std::fs::write(&path, &raw).expect("tamper write");
    assert!(FactoryGate::open_from_store(&path, None).is_err());

    let _ = std::fs::remove_file(&path);
}
