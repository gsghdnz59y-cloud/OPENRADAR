use chrono::{Duration, SecondsFormat, Utc};
use openradar::database;
use serde_json::Value;
use std::{path::Path, process::Command};
use tempfile::tempdir;

fn run(database_path: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_openradar"))
        .arg("--db")
        .arg(database_path)
        .args(args)
        .output()
        .expect("run openradar CLI")
}

#[test]
fn asset_cli_workflow_is_local_and_fails_closed() {
    let temporary = tempdir().unwrap();
    let database_path = temporary.path().join("workspace.db");

    let output = run(&database_path, &["init"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run(
        &database_path,
        &[
            "assets",
            "register",
            "Router.Example.com.",
            "--category",
            "router",
            "--confidence",
            "operator-confirmed",
            "--identification-basis",
            "operator inventory entry",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("registered locally"));
    assert!(String::from_utf8_lossy(&output.stdout).contains("No target network requests"));

    let duplicate = run(
        &database_path,
        &[
            "assets",
            "register",
            "router.example.com",
            "--category",
            "server",
            "--confidence",
            "inferred",
            "--identification-basis",
            "duplicate must not overwrite the first record",
        ],
    );
    assert!(duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stdout).contains("already exists"));

    let before_grant = run(&database_path, &["assets", "eligible"]);
    assert!(before_grant.status.success());
    let eligible: Value = serde_json::from_slice(&before_grant.stdout).unwrap();
    assert_eq!(eligible, Value::Array(Vec::new()));
    assert!(String::from_utf8_lossy(&before_grant.stderr).contains("no assessment was started"));

    let invalid_scope = run(
        &database_path,
        &[
            "assets",
            "register",
            "192.0.2.0/24",
            "--category",
            "router",
            "--identification-basis",
            "test",
        ],
    );
    assert!(!invalid_scope.status.success());

    let expiry = (Utc::now() + Duration::days(365)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let output = run(
        &database_path,
        &[
            "assets",
            "authorize",
            "router.example.com",
            "--basis",
            "explicit-authorization",
            "--asserted-by",
            "test operator",
            "--reference",
            "engagement TEST-42",
            "--expires-at",
            &expiry,
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("not independent proof"));

    let eligible_output = run(
        &database_path,
        &["assets", "eligible", "--category", "router"],
    );
    assert!(eligible_output.status.success());
    let eligible: Value = serde_json::from_slice(&eligible_output.stdout).unwrap();
    assert_eq!(eligible.as_array().unwrap().len(), 1);
    assert_eq!(eligible[0]["target"], "router.example.com");
    assert_eq!(eligible[0]["eligible_now"], true);
    assert_eq!(
        eligible[0]["identification_confidence"],
        "operator-confirmed"
    );

    let details = run(&database_path, &["assets", "show", "router.example.com"]);
    assert!(details.status.success());
    let details: Value = serde_json::from_slice(&details.stdout).unwrap();
    assert_eq!(
        details["authorizations"][0]["status"],
        "operator-asserted-active"
    );
    assert_eq!(
        details["authorizations"][0]["reference"],
        "engagement TEST-42"
    );

    let revoked = run(&database_path, &["assets", "revoke", "1"]);
    assert!(revoked.status.success());
    let eligible_after_revoke = run(&database_path, &["assets", "eligible"]);
    let eligible_after_revoke: Value =
        serde_json::from_slice(&eligible_after_revoke.stdout).unwrap();
    assert_eq!(eligible_after_revoke, Value::Array(Vec::new()));
    let details_after_revoke = run(&database_path, &["assets", "show", "router.example.com"]);
    let details_after_revoke: Value = serde_json::from_slice(&details_after_revoke.stdout).unwrap();
    assert_eq!(
        details_after_revoke["authorizations"][0]["status"],
        "revoked"
    );

    let connection = database::open(&database_path).unwrap();
    let counts = database::counts(&connection).unwrap();
    assert_eq!(counts.assets, 1);
    assert_eq!(counts.eligible_assets, 0);
    assert_eq!(database::integrity_check(&connection).unwrap(), "ok");
}
