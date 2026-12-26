//! Sets `SSH_MCP_BUILD`: the time of the last commit. Two builds with one
//! package version differ in it, so a newer one can replace the daemon of an
//! older one (ADR 0002). `0` outside a git checkout.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}

fn main() {
    let time = git(&["log", "-1", "--format=%ct"]).unwrap_or_else(|| "0".into());
    println!("cargo:rustc-env=SSH_MCP_BUILD={time}");
    // Without a reflog cargo falls back to every file of the package.
    if let Some(log) = git(&["rev-parse", "--git-path", "logs/HEAD"]) {
        if std::path::Path::new(&log).exists() {
            println!("cargo:rerun-if-changed=build.rs");
            println!("cargo:rerun-if-changed={log}");
        }
    }
}
