//! Offline 3-tier fleet replay driven by the Rust router. Reads recorded attempts (TSV on stdin), makes every escalate/stop decision with
//! `router::step`, and prints one JSON line per scenario. No network, no clock. Columns:
//! scenario  tier  idx  code  fingerprint  tokens  micro_usd  latency_ms      (fingerprint '-' = none)
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]
use mcaf_router::router;
use std::collections::BTreeMap;
use std::io::Read;

#[derive(Clone)]
struct Att {
    code: String,
    fp: Option<String>,
    tokens: u64,
    micro_usd: u64,
    latency_ms: u64,
}

fn main() {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        eprintln!("cannot read stdin");
        std::process::exit(2);
    }
    let mut sc: BTreeMap<String, BTreeMap<String, Vec<(u64, Att)>>> = BTreeMap::new();
    for ln in input.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = ln.split('\t').collect();
        if f.len() != 8 {
            eprintln!("bad row: {ln}");
            std::process::exit(2);
        }
        let n = |x: &str| x.parse::<u64>().unwrap_or(0);
        let a = Att { code: f[3].to_string(), fp: if f[4] == "-" { None } else { Some(f[4].to_string()) }, tokens: n(f[5]), micro_usd: n(f[6]), latency_ms: n(f[7]) };
        sc.entry(f[0].to_string()).or_default().entry(f[1].to_string()).or_default().push((n(f[2]), a));
    }
    for (name, tiers) in sc.iter_mut() {
        for v in tiers.values_mut() {
            v.sort_by_key(|(i, _)| *i);
        }
        let Some(mut ctx) = router::new_ctx("T2", false, None, None, None, None) else { continue };
        let mut cursor: BTreeMap<String, usize> = BTreeMap::new();
        let (mut tokens, mut usd, mut lat) = (0u64, 0u64, 0u64);
        let mut path: Vec<String> = vec!["T2".into()];
        let mut per_tier: BTreeMap<String, u64> = BTreeMap::new();
        let mut verdict = "EXHAUSTED_NO_VERDICT".to_string();
        loop {
            let tier = ctx.tier.clone();
            let idx = *cursor.get(&tier).unwrap_or(&0);
            let Some(att) = tiers.get(&tier).and_then(|v| v.get(idx)).map(|(_, a)| a.clone()) else { break };
            cursor.insert(tier.clone(), idx + 1);
            *per_tier.entry(tier.clone()).or_insert(0) += 1;
            tokens = tokens.saturating_add(att.tokens);
            usd = usd.saturating_add(att.micro_usd);
            lat = lat.saturating_add(att.latency_ms);
            ctx.state = "DISPATCHED".to_string();
            ctx = router::step(&ctx, Some("PASS"), None, true, None, false);
            ctx = router::step(&ctx, Some(att.code.as_str()), att.fp.as_deref(), true, None, true);
            match ctx.state.as_str() {
                "PROMOTE" => path.push(ctx.tier.clone()),
                "ACCEPTED" => {
                    verdict = "ACCEPTED".to_string();
                    break;
                }
                "HOLD" => {
                    verdict = format!("HOLD:{}", ctx.hold.clone().unwrap_or_default());
                    break;
                }
                _ => {}
            }
        }
        let pt: Vec<String> = per_tier.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        println!(
            "{{\"scenario\":\"{name}\",\"verdict\":\"{verdict}\",\"path\":\"{}\",\"attempts_per_tier\":{{{}}},\"tokens\":{tokens},\"micro_usd\":{usd},\"latency_ms\":{lat}}}",
            path.join(">"),
            pt.join(",")
        );
    }
}
