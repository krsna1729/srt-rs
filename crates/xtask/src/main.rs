use std::env;
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

mod audit;
mod ingest_matrix;
mod qualify;
mod reportcard;
mod scaling;

struct Step {
    name: &'static str,
    cmd: &'static str,
    args: &'static [&'static str],
    env: &'static [(&'static str, &'static str)],
    tool: Option<(&'static str, &'static str)>,
    cwd: Option<&'static str>,
    informational: bool,
}

struct StepResult {
    name: &'static str,
    passed: bool,
    informational: bool,
    seconds: f64,
}

const FMT: Step = Step {
    name: "fmt",
    cmd: "cargo",
    args: &["fmt", "--all", "--", "--check"],
    env: &[],
    tool: None,
    cwd: None,
    informational: false,
};

const CLIPPY: Step = Step {
    name: "clippy",
    cmd: "cargo",
    args: &[
        "clippy",
        "--workspace",
        "--all-targets",
        "--all-features",
        "--",
        "-D",
        "warnings",
    ],
    env: &[],
    tool: None,
    cwd: None,
    informational: false,
};

const DOC: Step = Step {
    name: "doc",
    cmd: "cargo",
    args: &["doc", "--workspace", "--all-features", "--no-deps"],
    env: &[("RUSTDOCFLAGS", "-D warnings")],
    tool: None,
    cwd: None,
    informational: false,
};

const TYPOS: Step = Step {
    name: "typos",
    cmd: "typos",
    args: &[],
    env: &[],
    tool: Some(("typos", "typos-cli")),
    cwd: None,
    informational: false,
};

const REPORTCARD: Step = Step {
    name: "reportcard",
    cmd: "cargo",
    args: &["xtask", "reportcard"],
    env: &[],
    tool: Some(("rust-code-analysis-cli", "rust-code-analysis-cli")),
    cwd: None,
    informational: false,
};

/// Every unit and integration test. nextest runs tests from all binaries
/// together, up to one per core, instead of one binary at a time; it does
/// not run doctests, so DOCTEST runs those.
const TEST: Step = Step {
    name: "test",
    cmd: "cargo",
    args: &["nextest", "run", "--workspace", "--all-features"],
    env: &[],
    tool: Some(("cargo-nextest", "cargo-nextest")),
    cwd: None,
    informational: false,
};

const DOCTEST: Step = Step {
    name: "doctest",
    cmd: "cargo",
    args: &["test", "--workspace", "--all-features", "--doc"],
    env: &[],
    tool: None,
    cwd: None,
    informational: false,
};

const AUDIT: Step = Step {
    name: "cargo-audit",
    cmd: "cargo",
    args: &["audit"],
    env: &[],
    tool: Some(("cargo-audit", "cargo-audit")),
    cwd: None,
    informational: false,
};

const DENY_PUBLISHED: Step = Step {
    name: "deny-published",
    cmd: "cargo",
    args: &[
        "deny",
        "--manifest-path",
        "crates/srt-protocol/Cargo.toml",
        "--exclude-dev",
        "--config",
        "deny-published.toml",
        "check",
        "advisories",
        "bans",
        "licenses",
        "sources",
    ],
    env: &[],
    tool: Some(("cargo-deny", "cargo-deny")),
    cwd: None,
    informational: false,
};

const DENY_WORKSPACE: Step = Step {
    name: "deny-workspace",
    cmd: "cargo",
    args: &["deny", "check", "advisories", "bans", "licenses", "sources"],
    env: &[],
    tool: Some(("cargo-deny", "cargo-deny")),
    cwd: None,
    informational: false,
};

const PACKAGE: Step = Step {
    name: "package",
    cmd: "cargo",
    args: &["package", "-p", "srt-proto", "--locked", "--allow-dirty"],
    env: &[],
    tool: None,
    cwd: None,
    informational: false,
};

const FUZZ_BUILD: Step = Step {
    name: "fuzz-build",
    cmd: "cargo",
    args: &["+nightly", "fuzz", "build"],
    env: &[],
    tool: Some(("cargo-fuzz", "cargo-fuzz")),
    cwd: Some("crates/srt-protocol"),
    informational: true,
};

const GEIGER_PROTOCOL: Step = Step {
    name: "geiger-protocol",
    cmd: "cargo",
    args: &["geiger", "--all-features", "--all-targets"],
    env: &[],
    tool: Some(("cargo-geiger", "cargo-geiger")),
    cwd: Some("crates/srt-protocol"),
    informational: true,
};

const GEIGER_TRANSPORT: Step = Step {
    name: "geiger-transport",
    cmd: "cargo",
    args: &["geiger", "--all-features", "--all-targets"],
    env: &[],
    tool: Some(("cargo-geiger", "cargo-geiger")),
    cwd: Some("crates/srt-transport"),
    informational: true,
};

const GEIGER_LIFECYCLE: Step = Step {
    name: "geiger-lifecycle",
    cmd: "cargo",
    args: &["geiger", "--all-features", "--all-targets"],
    env: &[],
    tool: Some(("cargo-geiger", "cargo-geiger")),
    cwd: Some("crates/srt-lifecycle"),
    informational: true,
};
const ASAN_PROTOCOL: Step = Step {
    name: "asan-protocol",
    cmd: "cargo",
    args: &[
        "+nightly",
        "test",
        "-p",
        "srt-proto",
        "--all-targets",
        "--target",
        "x86_64-unknown-linux-gnu",
    ],
    env: &[
        ("RUSTFLAGS", "-Zsanitizer=address"),
        ("RUSTDOCFLAGS", "-Zsanitizer=address"),
    ],
    tool: None,
    cwd: None,
    informational: false,
};

const ASAN_TRANSPORT: Step = Step {
    name: "asan-transport",
    cmd: "cargo",
    args: &[
        "+nightly",
        "test",
        "-p",
        "srt-transport",
        "--all-features",
        "--target",
        "x86_64-unknown-linux-gnu",
    ],
    env: &[
        ("RUSTFLAGS", "-Zsanitizer=address"),
        ("RUSTDOCFLAGS", "-Zsanitizer=address"),
    ],
    tool: None,
    cwd: None,
    informational: false,
};

/// Loom models (`#[cfg(loom)]` tests), in their own target directory so the
/// `--cfg loom` build never invalidates the ordinary one.
const LOOM: Step = Step {
    name: "loom",
    cmd: "cargo",
    args: &[
        "test",
        "-p",
        "srt-transport",
        "--lib",
        "--release",
        "--",
        "loom_tests",
    ],
    env: &[
        ("RUSTFLAGS", "--cfg loom"),
        ("CARGO_TARGET_DIR", "target/loom"),
    ],
    tool: None,
    cwd: None,
    informational: false,
};

const PRECOMMIT: &[&Step] = &[&FMT, &CLIPPY, &REPORTCARD, &DOC, &TYPOS];
/// The CI quality job. Loom and the fuzz targets run in their own CI jobs.
const CI_QUALITY: &[&Step] = &[
    &FMT,
    &CLIPPY,
    &REPORTCARD,
    &DOC,
    &TYPOS,
    &TEST,
    &DOCTEST,
    &AUDIT,
    &DENY_PUBLISHED,
    &DENY_WORKSPACE,
    &PACKAGE,
];
const CI: &[&Step] = &[
    &FMT,
    &CLIPPY,
    &REPORTCARD,
    &DOC,
    &TYPOS,
    &TEST,
    &DOCTEST,
    &LOOM,
    &AUDIT,
    &DENY_PUBLISHED,
    &DENY_WORKSPACE,
    &PACKAGE,
    &FUZZ_BUILD,
];
/// Commands that run one check step or a group of them.
fn run_check(arg: &str) -> Option<ExitCode> {
    Some(match arg {
        "fmt" => run_one(&FMT),
        "lint" => run_one(&CLIPPY),
        "doc" => run_one(&DOC),
        "typos" => run_one(&TYPOS),
        "test" => run_group(&[&TEST, &DOCTEST]),
        "loom" => run_one(&LOOM),
        "deny" => run_group(&[&DENY_PUBLISHED, &DENY_WORKSPACE]),
        "package" => run_one(&PACKAGE),
        "fuzz-build" => run_one(&FUZZ_BUILD),
        "geiger" => run_group(&[&GEIGER_PROTOCOL, &GEIGER_TRANSPORT, &GEIGER_LIFECYCLE]),
        "asan" => run_group(&[&ASAN_PROTOCOL, &ASAN_TRANSPORT]),
        "precommit" => run_group(PRECOMMIT),
        "ci" | "check-all" => run_group(CI),
        "ci-quality" => run_group(CI_QUALITY),
        _ => return None,
    })
}

fn main() -> ExitCode {
    let arg = env::args().nth(1).unwrap_or_default();
    if let Some(code) = run_check(&arg) {
        return code;
    }
    match arg.as_str() {
        "reportcard" => reportcard::run(&env::args().skip(2).collect::<Vec<_>>()),
        "install-hooks" => install_hooks(),
        "pgo" => run_pgo(&env::args().skip(2).collect::<Vec<_>>()),
        "audit" => audit::run(&env::args().skip(2).collect::<Vec<_>>()),
        "scaling" | "ingest-matrix" => run_sweep(&arg),
        "qualify" => qualify::run(&env::args().skip(2).collect::<Vec<_>>()),
        _ => {
            eprintln!("usage: cargo xtask <command>");
            eprintln!();
            eprintln!("commands:");
            eprintln!("  fmt            check formatting");
            eprintln!("  lint           clippy with -D warnings");
            eprintln!("  doc            rustdoc with -D warnings");
            eprintln!("  typos          spellcheck (needs typos-cli)");
            eprintln!("  test           workspace tests (needs cargo-nextest) and doctests");
            eprintln!("  loom           loom concurrency models");
            eprintln!("  deny           advisory and license audit (needs cargo-deny)");
            eprintln!("  package        dry-run package of srt-proto");
            eprintln!("  fuzz-build     compile fuzz targets (needs cargo-fuzz + nightly)");
            eprintln!("  geiger         unsafe surface inventory (needs cargo-geiger)");
            eprintln!("  reportcard     complexity and maintainability ratchet");
            eprintln!("  asan           run AddressSanitizer tests (needs nightly)");
            eprintln!("  precommit      fast gate: fmt + clippy + reportcard + doc + typos");
            eprintln!("  ci             full gate: all checks + report card");
            eprintln!("  check-all      alias for ci");
            eprintln!("  ci-quality     the CI quality job: ci without loom and fuzz-build");
            eprintln!("  install-hooks  set core.hooksPath to .githooks");
            eprintln!(
                "  pgo            generate, build, or run benchmarks under x86-64-v3 PGO (--reuse-profile skips regen)"
            );
            eprintln!("  audit          run x86-64-v3 / PGO ISA and codegen audit");
            eprintln!(
                "  ingest-matrix  listener layout x publisher-count matrix on the production Owner"
            );
            ExitCode::FAILURE
        }
    }
}

/// Live sweeps that build and run srt-bench with their own arguments.
fn run_sweep(command: &str) -> ExitCode {
    let args = env::args().skip(2).collect::<Vec<_>>();
    if command == "scaling" {
        scaling::run(&args)
    } else {
        ingest_matrix::run(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
            &args,
        )
    }
}

fn run_one(step: &Step) -> ExitCode {
    if !require_tool(step) {
        return ExitCode::FAILURE;
    }
    let r = execute(step);
    print_report(&[r])
}

fn run_group(steps: &[&Step]) -> ExitCode {
    let mut runnable = Vec::new();
    for s in steps {
        if require_tool(s) {
            runnable.push(*s);
        } else if !s.informational {
            return ExitCode::FAILURE;
        }
    }
    let results: Vec<_> = runnable.iter().map(|s| execute(s)).collect();
    print_report(&results)
}

fn print_report(results: &[StepResult]) -> ExitCode {
    let total: f64 = results.iter().map(|r| r.seconds).sum();
    let all_passed = results.iter().all(|r| r.passed || r.informational);

    eprintln!();
    eprintln!("  {:<20} {:>6} {:>8}", "check", "result", "time");
    eprintln!("  {}", "-".repeat(38));
    for r in results {
        let tag = if r.informational {
            "info"
        } else if r.passed {
            "pass"
        } else {
            "FAIL"
        };
        eprintln!("  {:<20} {:>6} {:>7.1}s", r.name, tag, r.seconds);
    }
    eprintln!("  {}", "-".repeat(38));
    eprintln!("  {:<20} {:>6} {:>7.1}s", "", "", total);
    eprintln!();

    if all_passed {
        eprintln!("  all checks passed");
        ExitCode::SUCCESS
    } else {
        let failed: Vec<_> = results
            .iter()
            .filter(|r| !r.passed && !r.informational)
            .map(|r| r.name)
            .collect();
        eprintln!("  FAILED: {}", failed.join(", "));
        ExitCode::FAILURE
    }
}

fn require_tool(step: &Step) -> bool {
    let Some((bin, crate_name)) = step.tool else {
        return true;
    };
    let found = if bin.starts_with("cargo-") {
        Command::new("cargo")
            .arg(bin.trim_start_matches("cargo-"))
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else {
        Command::new(bin)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    if !found {
        eprintln!("  {bin}: not found. Install with: cargo install {crate_name} --locked");
    }
    found
}

fn cmd_line(step: &Step) -> String {
    let mut parts = Vec::new();
    for &(k, v) in step.env {
        parts.push(format!("{k}=\"{v}\""));
    }
    parts.push(step.cmd.to_string());
    parts.extend(step.args.iter().map(|a| (*a).to_string()));
    parts.join(" ")
}

fn execute(step: &Step) -> StepResult {
    let header = format!(" {} ", step.name);
    eprintln!();
    eprintln!("  {header:=^60}");
    eprintln!("  $ {}", cmd_line(step));
    if let Some(dir) = step.cwd {
        eprintln!("    (in {dir})");
    }
    eprintln!();

    let start = Instant::now();
    let mut c = Command::new(step.cmd);
    c.args(step.args);
    for &(k, v) in step.env {
        c.env(k, v);
    }
    if let Some(dir) = step.cwd {
        c.current_dir(dir);
    }
    let passed = c.status().is_ok_and(|s| s.success());
    StepResult {
        name: step.name,
        passed,
        informational: step.informational,
        seconds: start.elapsed().as_secs_f64(),
    }
}

fn install_hooks() -> ExitCode {
    let status = Command::new("git")
        .args(["config", "core.hooksPath", ".githooks"])
        .status();
    if status.is_ok_and(|s| s.success()) {
        eprintln!("  set core.hooksPath = .githooks");
        ExitCode::SUCCESS
    } else {
        eprintln!("  failed to set core.hooksPath");
        ExitCode::FAILURE
    }
}

fn resolve_llvm_profdata() -> String {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let profdata_tool = std::path::PathBuf::from(&sysroot)
        .join("lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata");
    if profdata_tool.exists() {
        profdata_tool.to_string_lossy().to_string()
    } else {
        "llvm-profdata".to_string()
    }
}

fn generate_and_merge_pgo(pgo_dir: &str, merged_profdata: &str) -> bool {
    let _ = std::fs::remove_dir_all(pgo_dir);
    if let Err(e) = std::fs::create_dir_all(pgo_dir) {
        eprintln!("failed creating {pgo_dir}: {e}");
        return false;
    }

    eprintln!("=== 1. Profile Generation Run (Healthy + Loss/Reorder Matrix) ===");
    let gen_status = Command::new("cargo")
        .args([
            "test",
            "--release",
            "-p",
            "srt-proto",
            "-p",
            "srt-transport",
            "--",
            "--nocapture",
        ])
        .env(
            "RUSTFLAGS",
            format!("-C target-cpu=x86-64-v3 -C profile-generate={pgo_dir}"),
        )
        .status();
    if !gen_status.is_ok_and(|s| s.success()) {
        return false;
    }

    eprintln!("=== 2. Merging Raw PGO Profile Data ===");
    let profdata_cmd = resolve_llvm_profdata();
    let merge_status = Command::new(&profdata_cmd)
        .args(["merge", "-o", merged_profdata, pgo_dir])
        .status();
    merge_status.is_ok_and(|s| s.success())
}

fn parse_pgo_bench_args(args: &[String]) -> Vec<String> {
    let mut bench_args = Vec::new();
    let mut seen_bench_flag = false;
    for a in args {
        if a == "--reuse-profile" {
            continue;
        }
        if !seen_bench_flag && (a == "--bench" || a == "bench") {
            seen_bench_flag = true;
            continue;
        }
        bench_args.push(a.clone());
    }
    bench_args
}

fn run_pgo_bench(pgo_target: &str, merged_profdata: &str, args: &[String]) -> ExitCode {
    eprintln!("=== Running Benchmark under x86-64-v3 + PGO (target_dir: {pgo_target}) ===");
    let bench_args = parse_pgo_bench_args(args);
    let mut cmd = Command::new("cargo");
    cmd.arg("bench");
    if bench_args.is_empty() {
        cmd.args(["-p", "srt-proto", "--bench", "receiver_window_validation"]);
    } else {
        cmd.args(&bench_args);
    }
    cmd.env("CARGO_TARGET_DIR", pgo_target);
    cmd.env(
        "RUSTFLAGS",
        format!("-C target-cpu=x86-64-v3 -C profile-use={merged_profdata}"),
    );
    let status = cmd.status();
    if status.is_ok_and(|s| s.success()) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_pgo_build(pgo_target: &str, merged_profdata: &str) -> ExitCode {
    eprintln!("=== 3. Compiling Release with Profile-Use (target_dir: {pgo_target}) ===");
    let status = Command::new("cargo")
        .args(["build", "--release"])
        .env("CARGO_TARGET_DIR", pgo_target)
        .env(
            "RUSTFLAGS",
            format!("-C target-cpu=x86-64-v3 -C profile-use={merged_profdata}"),
        )
        .status();
    if status.is_ok_and(|s| s.success()) {
        eprintln!(
            "PGO build successfully compiled with x86-64-v3 profile guidance at {pgo_target}/release!"
        );
        eprintln!("To run benchmarks under PGO:");
        eprintln!("  cargo xtask pgo --bench [BENCH_ARGS]");
        eprintln!("  or directly:");
        eprintln!(
            "  RUSTFLAGS=\"-C target-cpu=x86-64-v3 -C profile-use={merged_profdata}\" CARGO_TARGET_DIR={pgo_target} cargo bench ..."
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_pgo(args: &[String]) -> ExitCode {
    let pgo_dir = "/tmp/srt-pgo-data";
    let merged_profdata = format!("{pgo_dir}/merged.profdata");
    let pgo_target = "target/build-pgo";

    let reuse_profile = args.iter().any(|a| a == "--reuse-profile");
    let has_merged = std::path::Path::new(&merged_profdata).exists();
    let is_bench = args.iter().any(|a| a == "--bench" || a == "bench");

    // Regenerate by default to guarantee fresh training profiles unless --reuse-profile is passed
    if (!reuse_profile || !has_merged) && !generate_and_merge_pgo(pgo_dir, &merged_profdata) {
        return ExitCode::FAILURE;
    }

    if is_bench {
        run_pgo_bench(pgo_target, &merged_profdata, args)
    } else {
        run_pgo_build(pgo_target, &merged_profdata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pgo_bench_args_with_reuse_profile() {
        let args = vec![
            "--reuse-profile".to_string(),
            "--bench".to_string(),
            "-p".to_string(),
            "srt-proto".to_string(),
            "--bench".to_string(),
            "receiver_window_validation".to_string(),
        ];
        let parsed = parse_pgo_bench_args(&args);
        assert_eq!(
            parsed,
            vec![
                "-p".to_string(),
                "srt-proto".to_string(),
                "--bench".to_string(),
                "receiver_window_validation".to_string(),
            ]
        );
    }

    #[test]
    fn test_parse_pgo_bench_args_empty_defaults() {
        let args = vec!["--bench".to_string()];
        let parsed = parse_pgo_bench_args(&args);
        assert!(parsed.is_empty());
    }
}
