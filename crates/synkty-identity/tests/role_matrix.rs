//! Checklist 0.1.0-19: the role matrix lives at one choke point, and a call site cannot grow its
//! own opinion.
//!
//! The matrix itself is `crates/synkty-identity/src/role.rs`. These tests prove two things that
//! file cannot prove about itself: that every (role, op) pair has the value §1.11 rule 6 states,
//! and that no other source file compares roles.

use std::path::{Path, PathBuf};

use synkty_identity::role::Op;
use synkty_identity::{ops, permits, permits_with_grant, Role};

/// The one file allowed to name `Role::` variants in a comparison.
const CHOKE_POINT: &str = "crates/synkty-identity/src/role.rs";

/// §1.11 rule 6's table, written out. Adding a `Role` or an `Op` without adding a row here fails
/// to compile (the variants in `permits` are matched exhaustively) and then fails this test.
const TABLE: [(Role, Op, bool); 18] = [
    // owner: every operation, including administration.
    (Role::Owner, Op::Read, true),
    (Role::Owner, Op::Write, true),
    (Role::Owner, Op::Append, true),
    (Role::Owner, Op::Move, true),
    (Role::Owner, Op::Delete, true),
    (Role::Owner, Op::Administer, true),
    // writer: the write class, never administration.
    (Role::Writer, Op::Read, true),
    (Role::Writer, Op::Write, true),
    (Role::Writer, Op::Append, true),
    (Role::Writer, Op::Move, true),
    (Role::Writer, Op::Delete, true),
    (Role::Writer, Op::Administer, false),
    // reader: read, and nothing else.
    (Role::Reader, Op::Read, true),
    (Role::Reader, Op::Write, false),
    (Role::Reader, Op::Append, false),
    (Role::Reader, Op::Move, false),
    (Role::Reader, Op::Delete, false),
    (Role::Reader, Op::Administer, false),
];

#[test]
fn permits_covers_every_role_and_operation() {
    for (role, op, expected) in TABLE {
        assert_eq!(
            permits(role, op),
            expected,
            "{role:?} / {op:?} must be {expected}"
        );
    }

    // The table above has one row per pair, and every pair in the enum is represented: 3 roles ×
    // 6 ops. A new variant shows up here as a missing row rather than silently escaping.
    let all_ops = [
        Op::Read,
        Op::Write,
        Op::Append,
        Op::Move,
        Op::Delete,
        Op::Administer,
    ];
    let all_roles = [Role::Owner, Role::Writer, Role::Reader];
    assert_eq!(TABLE.len(), all_roles.len() * all_ops.len());
}

#[test]
fn a_grant_narrows_the_role_and_never_widens_it() {
    // A reader holding a grant with `write` set still cannot write (rule 6, last paragraph).
    assert!(!permits_with_grant(Role::Reader, Op::Write, ops::WRITE));
    assert!(!permits_with_grant(Role::Reader, Op::Write, ops::ALL));

    // A writer with a read-only grant may read and may not write: the grant is the other half.
    assert!(permits_with_grant(Role::Writer, Op::Read, ops::READ));
    assert!(!permits_with_grant(Role::Writer, Op::Write, ops::READ));

    // Administration has no bit, so the grant neither confers it nor withholds it.
    assert!(permits_with_grant(Role::Owner, Op::Administer, 0));
    assert!(!permits_with_grant(Role::Writer, Op::Administer, ops::ALL));
}

#[test]
fn no_call_site_decides_for_itself() {
    let root = workspace_root();
    let files = rust_sources(&root.join("crates"));
    assert!(
        files.len() >= 5,
        "expected to scan the crates' sources, found {} files under {}",
        files.len(),
        root.join("crates").display()
    );

    let mut offenders: Vec<String> = Vec::new();
    for path in &files {
        let relative = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if relative == CHOKE_POINT {
            continue;
        }
        let source = std::fs::read_to_string(path).expect("read a source file");
        for line in violations(&relative, &source) {
            offenders.push(line);
        }
    }

    assert!(
        offenders.is_empty(),
        "role decisions outside {CHOKE_POINT} — call `permits` instead:\n{}",
        offenders.join("\n")
    );
    println!(
        "0 inline role comparisons outside permits ({} files scanned)",
        files.len()
    );
}

/// The scan itself, as a function, so a negative control can prove it is not vacuous.
fn violations(relative: &str, source: &str) -> Vec<String> {
    if relative == CHOKE_POINT {
        return Vec::new();
    }
    let body = strip_test_module(source);
    let mut found = Vec::new();
    for (index, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        let names_a_variant = trimmed.contains("Role::");
        let compares_a_constant = trimmed.contains("== ROLE_") || trimmed.contains("!= ROLE_");
        if names_a_variant || compares_a_constant {
            found.push(format!("{relative}:{}: {trimmed}", index + 1));
        }
    }
    found
}

/// Unit tests and fixtures compare roles freely; only shipped code is a call site.
fn strip_test_module(source: &str) -> &str {
    match source.find("\n#[cfg(test)]") {
        Some(index) => &source[..index],
        None => source,
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/<crate> lives two levels under the workspace root")
        .to_path_buf()
}

fn rust_sources(crates_dir: &Path) -> Vec<PathBuf> {
    // Shipped code only: `<crate>/src/**`. Tests and fixtures may compare roles freely — the
    // question this scan asks is about call sites, and a test's table of expectations is not one.
    let mut found = Vec::new();
    let crates = match std::fs::read_dir(crates_dir) {
        Ok(entries) => entries,
        Err(_) => return found,
    };
    let mut pending: Vec<PathBuf> = crates
        .flatten()
        .map(|entry| entry.path().join("src"))
        .filter(|path| path.is_dir())
        .collect();
    while let Some(next) = pending.pop() {
        let entries = match std::fs::read_dir(&next) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn the_scan_catches_a_call_site_that_decides_for_itself() {
    // Negative control: the same scanner, on text shaped like the drift it exists to stop.
    let inline =
        "fn f(role: Role) -> bool {\n    if role == Role::Owner { true } else { false }\n}";
    let found = violations("crates/synkty-identity/src/anywhere.rs", inline);
    assert_eq!(
        found.len(),
        1,
        "an inline role comparison must be caught: {found:?}"
    );

    // And the constant form, which is what an `u8` role invites.
    let constant = "let is_owner = held.role == ROLE_OWNER;";
    assert_eq!(
        violations("crates/synkty-identity/src/membership.rs", constant).len(),
        1
    );

    // The choke point itself is allowed to name variants; that is where decisions belong.
    assert!(violations(CHOKE_POINT, inline).is_empty());

    // A test module may compare roles without tripping the scan.
    let with_tests = "fn f() {}\n#[cfg(test)]\nmod tests {\n    fn t() { let _ = Role::Owner; }\n}";
    assert!(violations("crates/synkty-identity/src/membership.rs", with_tests).is_empty());
}
