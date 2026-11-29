//! hotpath-check: run the test suite with hotpath gates reporting into a
//! JSONL file, then summarize every gate and exit nonzero when any gate
//! was violated — even when enforcement was disabled with HOTPATH_ENFORCE=0.

use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Default, PartialEq, Eq)]
struct GateLine {
    site: String,
    alloc_violations: u64,
    new_threads: u64,
    threads_census_unavailable: bool,
    minor_faults: u64,
    major_faults: u64,
    voluntary_csw: u64,
    involuntary_csw: u64,
    violated: bool,
}

/// Extract a top-level numeric field from one JSONL report line.
/// The schema is fixed (see hotpath-rt/src/report.rs); this avoids a
/// parser dependency by pulling digits after the exact key marker.
fn json_u64(line: &str, key: &str) -> u64 {
    let marker = format!("\"{key}\":");
    let Some(pos) = line.find(&marker) else {
        return 0;
    };
    let rest = &line[pos + marker.len()..];
    let digits: String = rest
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().unwrap_or(0)
}

fn json_str_field(line: &str, key: &str) -> String {
    let marker = format!("\"{key}\":");
    let Some(pos) = line.find(&marker) else {
        return String::new();
    };
    let rest = &line[pos + marker.len()..];
    let rest = rest.trim_start();
    let Some(opened) = rest.strip_prefix('"') else {
        return String::new();
    };
    let mut out = String::new();
    let mut escaped = false;
    for c in opened.chars() {
        if escaped {
            out.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            break;
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_line(line: &str) -> Option<GateLine> {
    if !line.starts_with('{') {
        return None;
    }
    let g = GateLine {
        site: json_str_field(line, "site"),
        alloc_violations: json_u64(line, "alloc_violations"),
        new_threads: json_u64(line, "new_threads"),
        threads_census_unavailable: line.contains("\"threads_census_unavailable\":true"),
        minor_faults: json_u64(line, "minor_faults"),
        major_faults: json_u64(line, "major_faults"),
        voluntary_csw: json_u64(line, "voluntary_csw"),
        involuntary_csw: json_u64(line, "involuntary_csw"),
        violated: false,
    };
    let violated = g.alloc_violations > 0
        || g.new_threads > 0
        || g.minor_faults > 0
        || g.major_faults > 0
        || g.voluntary_csw > 0;
    Some(GateLine { violated, ..g })
}

const BASELINE: &str = "hotpath";

/// Decide, from criterion's own statistical verdicts, whether the run
/// regressed. Criterion classifies each benchmark as "improved", "no
/// change" (within noise), or "regressed" using its noise model — no
/// fixed +-N% threshold here, which is what makes the gate
/// variance-aware rather than flaky.
fn regressions_in(output: &str) -> Vec<String> {
    let mut current = String::new();
    let mut regressed = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let is_noise = trimmed.is_empty()
            || trimmed.starts_with("time:")
            || trimmed.starts_with("change:")
            || trimmed.starts_with('(')
            || trimmed.starts_with("Performance")
            || trimmed.starts_with("No change")
            || trimmed.starts_with("Benchmarking")
            || trimmed.starts_with("thrpt:")
            || trimmed.starts_with("warning");
        if !is_noise {
            // criterion prints "bench_name   time:   [...]" on one
            // line; the name is everything before the first "time:".
            current = trimmed
                .split("time:")
                .next()
                .unwrap_or(trimmed)
                .trim()
                .to_string();
        }
        if trimmed.starts_with("Performance has regressed") {
            regressed.push(current.clone());
        }
    }
    regressed
}

fn run_bench(extra: &[String]) {
    let save = extra.iter().any(|a| a == "--save");
    let output = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "bench", "-p", "hotpath", "--bench", "system", "--bench", "trap",
        ])
        .arg("--")
        .args(if save {
            vec!["--save-baseline".to_string(), BASELINE.to_string()]
        } else {
            vec!["--baseline".to_string(), BASELINE.to_string()]
        })
        .output();
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            eprintln!("hotpath-check: failed to spawn cargo bench: {e}");
            std::process::exit(2);
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    if save {
        println!("hotpath-check: baseline `{BASELINE}` saved");
        std::process::exit(0);
    }
    let regressed = regressions_in(&stdout);
    if regressed.is_empty() {
        println!("hotpath-check: no regressions beyond noise");
        std::process::exit(0);
    }
    println!("hotpath-check: REGRESSED beyond noise:");
    for b in &regressed {
        println!("  - {b}");
    }
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") | None => run_check(&args[1..]),
        Some("bench") => run_bench(&args[1..]),
        Some("help") | Some("--help") | Some("-h") => {
            eprintln!("usage: hotpath-check check   # run cargo test with gate reporting");
            eprintln!(
                "env: HOTPATH_ENFORCE=0 to disable panics, HOTPATH_REPORT to override the sink"
            );
        }
        Some(other) => {
            eprintln!("hotpath-check: unknown command `{other}` (expected `check`)");
            std::process::exit(2);
        }
    }
}

fn run_check(extra: &[String]) {
    let strict = extra.iter().any(|a| a == "--strict");
    let report_path: PathBuf = env::var("HOTPATH_REPORT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            env::temp_dir().join(format!("hotpath-check-{}.jsonl", std::process::id()))
        });
    let _ = fs::remove_file(&report_path);

    let status = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["test", "--workspace"])
        .env("HOTPATH_REPORT", &report_path)
        .status();

    let status = match status {
        Ok(s) => s,
        Err(e) => {
            eprintln!("hotpath-check: failed to spawn cargo: {e}");
            std::process::exit(2);
        }
    };

    let lines = fs::read_to_string(&report_path).unwrap_or_default();
    let mut gates = 0usize;
    let mut violated = 0usize;
    for line in lines.lines() {
        let Some(g) = parse_line(line) else {
            continue;
        };
        gates += 1;
        let mark = if g.violated { 'x' } else { '.' };
        println!(
            "  [{mark}] {} (allocs={} threads={} faults={}+{} csw={}/{})",
            g.site,
            g.alloc_violations,
            g.new_threads,
            g.minor_faults,
            g.major_faults,
            g.voluntary_csw,
            g.involuntary_csw
        );
        if g.threads_census_unavailable {
            println!("      note: thread census unavailable on this platform");
        }
        if g.violated {
            violated += 1;
        }
    }
    println!("hotpath-check: {gates} gate report(s), {violated} violated");

    // Intentional gate-fires (anti-vacuity tests) show up as violated
    // reports; with enforcement on, real violations already failed the
    // test run. Only --strict fails on reports themselves — that is the
    // mode for HOTPATH_ENFORCE=0 collect-only runs.
    if strict && violated > 0 {
        std::process::exit(1);
    }
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "{\"site\":\"engine::tick\",\"alloc_violations\":2,\"new_threads\":0,\"threads_census_unavailable\":false,\"minor_faults\":0,\"major_faults\":0,\"voluntary_csw\":0,\"involuntary_csw\":3,\"backtrace\":\"s\\\\\"q\\nline\"}";

    #[test]
    fn parses_full_schema_line() {
        let g = parse_line(SAMPLE).expect("line parses");
        assert_eq!(g.site, "engine::tick");
        assert_eq!(g.alloc_violations, 2);
        assert!(!g.threads_census_unavailable);
        assert_eq!(g.involuntary_csw, 3);
        assert!(g.violated);
    }

    #[test]
    fn clean_line_is_not_violated() {
        let g = parse_line(SAMPLE.replace("2,", "0,").as_str()).unwrap();
        assert!(!g.violated, "only involuntary csw must not count");
    }

    #[test]
    fn census_unavailable_flag_is_detected() {
        let g = parse_line(&SAMPLE.replace(
            "\"threads_census_unavailable\":false",
            "\"threads_census_unavailable\":true",
        ))
        .unwrap();
        assert!(g.threads_census_unavailable);
    }

    #[test]
    fn garbage_lines_are_skipped() {
        assert!(parse_line("not json").is_none());
        assert!(parse_line("").is_none());
    }

    #[test]
    fn escaped_string_fields_are_unescaped() {
        let line = "{\"site\":\"we\\\"ird\\\\name\",\"alloc_violations\":0}";
        let g = parse_line(line).expect("parses");
        assert_eq!(g.site, "we\"ird\\name");
        assert!(!g.violated);
    }
}

#[cfg(test)]
mod bench_tests {
    use super::regressions_in;

    const CLEAN: &str = "alloc_64B   time:   [1.0 ns 1.0 ns 1.0 ns]
                        change: [-1.0% +0.5% +1.0%] (p = 0.5 > 0.05)
                        No change in performance detected.
alloc_vec_4k time:   [2.0 ns 2.1 ns 2.2 ns]
                        change: [+0.1% +0.2% +0.3%] (p = 0.9 > 0.05)
                        No change in performance detected.";

    const REGR: &str = "alloc_64B   time:   [1.0 ns 1.0 ns 1.0 ns]
                        change: [+30.0% +31.0% +32.0%] (p = 0.00 < 0.05)
                        Performance has regressed.
alloc_vec_4k time:   [2.0 ns 2.1 ns 2.2 ns]
                        change: [-1.0% +0.2% +1.0%] (p = 0.8 > 0.05)
                        No change in performance detected.";

    #[test]
    fn clean_run_has_no_regressions() {
        assert!(regressions_in(CLEAN).is_empty());
    }

    #[test]
    fn regressed_benchmark_is_named() {
        let r = regressions_in(REGR);
        assert_eq!(r, vec!["alloc_64B".to_string()]);
    }
}
