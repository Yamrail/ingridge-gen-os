use std::env;
use std::process;
use yr_calc_gate::{
    check_budget_ceiling, check_safety_factor, Quantity, Unit, EXIT_ACCEPT, EXIT_INCONCLUSIVE,
    EXIT_REJECT,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: yr-calc-gate <safety-factor <allow> <actual> <min_sf> | budget <spent> <req> <ceiling>>");
        process::exit(EXIT_INCONCLUSIVE);
    }
    match args[1].as_str() {
        "safety-factor" if args.len() == 5 => {
            let Ok(allow) = args[2].parse::<f64>() else {
                process::exit(EXIT_INCONCLUSIVE);
            };
            let Ok(actual) = args[3].parse::<f64>() else {
                process::exit(EXIT_INCONCLUSIVE);
            };
            let Ok(min_sf) = args[4].parse::<f64>() else {
                process::exit(EXIT_INCONCLUSIVE);
            };
            let q_a = Quantity {
                value: allow,
                unit: Unit::MegaPascal,
            };
            let q_b = Quantity {
                value: actual,
                unit: Unit::MegaPascal,
            };
            match check_safety_factor(&q_a, &q_b, min_sf) {
                Ok(sf) => {
                    println!("{{\"tool\":\"yr-calc-gate\",\"verdict\":\"ACCEPT\",\"exit_code\":0,\"authority_effect\":\"NONE\",\"safety_factor\":{sf:.6}}}");
                    process::exit(EXIT_ACCEPT);
                }
                Err(e) => {
                    println!("{{\"tool\":\"yr-calc-gate\",\"verdict\":\"REJECT\",\"exit_code\":10,\"authority_effect\":\"NONE\",\"error\":\"{e:?}\"}}");
                    process::exit(EXIT_REJECT);
                }
            }
        }
        "budget" if args.len() == 5 => {
            let (Ok(s), Ok(r), Ok(c)) = (
                args[2].parse::<u128>(),
                args[3].parse::<u128>(),
                args[4].parse::<u128>(),
            ) else {
                process::exit(EXIT_INCONCLUSIVE);
            };
            match check_budget_ceiling(s, r, c) {
                Ok(total) => {
                    println!("{{\"tool\":\"yr-calc-gate\",\"verdict\":\"ACCEPT\",\"exit_code\":0,\"authority_effect\":\"NONE\",\"new_total\":{total}}}");
                    process::exit(EXIT_ACCEPT);
                }
                Err(e) => {
                    println!("{{\"tool\":\"yr-calc-gate\",\"verdict\":\"REJECT\",\"exit_code\":10,\"authority_effect\":\"NONE\",\"error\":\"{e:?}\"}}");
                    process::exit(EXIT_REJECT);
                }
            }
        }
        _ => {
            eprintln!("INCONCLUSIVE: invalid subcommand or argument count");
            process::exit(EXIT_INCONCLUSIVE);
        }
    }
}
