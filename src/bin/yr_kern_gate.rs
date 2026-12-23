//! Out-of-process CLI binary for Step 2 OS<->Kern 5-predicate Fail-Closed Gate.
//! Zero external crates; communicates via strict RFC 8259 JSON over stdin/stdout.

use std::env;
use std::io::{self, Read};
use std::process;

use factory_gate::ed25519::SigningKey;
use factory_gate::kern_boundary::{
    canonical_policy_signing_message_v2, evaluate_gate_envelope, extract_json_str_strict,
    STEP2_DOMAIN_TAG,
};
use factory_gate::sha256::{hex, sha256_hex};

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 3 && args[1] == "--extract-json-str" {
        let mut input = String::new();
        io::stdin().read_to_string(&mut input).unwrap_or(0);
        match extract_json_str_strict(&input, &args[2]) {
            Some(v) => println!("{{\"found\":true,\"value\":\"{}\"}}", escape_json(&v)),
            None => println!("{{\"found\":false,\"value\":null}}"),
        }
        return;
    }

    if args.len() >= 8 && args[1] == "--sign-ephemeral" {
        // seed_label epoch payload transition_type parent_epoch issued_at expires_at [domain_tag]
        let seed_label = &args[2];
        let epoch: u64 = args[3].parse().expect("epoch u64");
        let payload = &args[4];
        let transition_type = &args[5];
        let parent_epoch: u64 = args[6].parse().expect("parent_epoch u64");
        let issued_at: u64 = args[7].parse().expect("issued_at u64");
        let expires_at: u64 = args.get(8).and_then(|s| s.parse().ok()).unwrap_or(issued_at + 120);
        let domain_tag = args.get(9).map(|s| s.as_str()).unwrap_or(STEP2_DOMAIN_TAG);
        let sk = SigningKey::from_seed_material(seed_label.as_bytes());
        let pk_hex = hex(&sk.verifying_key());
        let digest = sha256_hex(payload.as_bytes());
        let msg = canonical_policy_signing_message_v2(
            domain_tag, epoch, &digest, transition_type, parent_epoch, issued_at, expires_at,
        );
        let sig_hex = hex(&sk.sign(msg.as_bytes()));
        println!(
            "{{\"verifying_key_hex\":\"{pk_hex}\",\"policy_sha256\":\"{digest}\",\"ed25519_sig_hex\":\"{sig_hex}\",\"domain_tag\":\"{domain_tag}\"}}"
        );
        return;
    }

    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap_or(0);
    let ev = evaluate_gate_envelope(&input);
    let reasons_json: Vec<String> = ev
        .denial_reasons
        .iter()
        .map(|r| format!("\"{}\"", escape_json(r)))
        .collect();
    let decision = if ev.workload_start_authorized {
        "ALLOW"
    } else {
        "DENY_FAIL_CLOSED"
    };
    println!(
        "{{\"decision\":\"{decision}\",\"control_ready\":{},\"telemetry_ready\":{},\"enforcement_ready\":{},\"policy_bound\":{},\"workload_start_authorized\":{},\"denial_reasons\":[{}]}}",
        ev.control_ready,
        ev.telemetry_ready,
        ev.enforcement_ready,
        ev.policy_bound,
        ev.workload_start_authorized,
        reasons_json.join(",")
    );
    if !ev.workload_start_authorized {
        process::exit(10);
    }
}
