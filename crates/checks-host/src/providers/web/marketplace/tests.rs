use std::time::Duration;

use garrison_core::time::Timestamp;
use garrison_testing::http::{answer, serve};
use serde_json::{Value, json};

use super::*;
use crate::testing::{Canned, Remembered, assert_dated, config, context, now};

fn plugin(name: &str, version: &str) -> Value {
    json!({
        "slug":name, "type":"plugin","status":"approved",
        "latest":{"version":version,"channel":"stable","yanked":null}
    })
}

fn page(number: usize, total: usize, rows: &[Value]) -> String {
    let list = json!({"data":rows,"meta":{"page":number,"total":total,"perPage":50}});
    answer(200, &list.to_string())
}

fn until() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[test]
fn a_public_list_across_pages_contains_no_installed_names_or_versions_in_the_request() {
    let rows: Vec<_> = (0..50)
        .map(|i| plugin(&format!("other-{i}"), "1.0.0"))
        .collect();
    let mut link = plugin("external-link-warning", "2.10.0");
    link["latest"]["minAppVersion"] = json!("1.24.0");
    link["latest"]["maxAppVersion"] = json!("1.30.0");
    let server = serve(vec![page(1, 51, &rows), page(2, 51, &[link])]);
    let directory = tempfile::tempdir().unwrap();
    let cfg = config(directory.path());
    let runner = Canned(String::new());
    let ctx = context(&cfg, &runner);
    let listing = catalogue(&ctx, &server.url, until());
    let installed = Installed {
        name: "external-link-warning",
        version: Some("2.9.9"),
    };
    let card = installed.observation(&ctx, Some(&listing)).unwrap();
    assert_eq!(card.id, "bulwark.release.external-link-warning");
    assert_eq!(card.state, State::Warning);
    assert_eq!(
        card.findings,
        [
            "2.10.0 available (installed 2.9.9). Minimum Bulwark version 1.24.0. Maximum Bulwark version 1.30.0."
        ]
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with(
        "GET /api/v2/extensions?type=plugin&channel=stable&perPage=50&page=1 HTTP/1.1\r\n"
    ));
    assert!(requests[1].starts_with(
        "GET /api/v2/extensions?type=plugin&channel=stable&perPage=50&page=2 HTTP/1.1\r\n"
    ));
    assert!(!requests.join("").contains("external-link-warning"));
    assert!(!requests.join("").contains("2.9.9"));
}

#[test]
fn a_failed_refresh_is_unknown_until_the_hourly_retry() {
    let list = page(1, 1, &[plugin("spam-score", "1.2.0")]);
    let server = serve(vec![
        list,
        answer(503, "untrusted body"),
        page(1, 1, &[plugin("spam-score", "1.3.0")]),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let memory = Remembered::default();
    let check = |offset, version| {
        let runner = Canned(String::new());
        let mut ctx = context(&config, &runner);
        ctx.memory = &memory;
        ctx.now = Timestamp::from_second(now().as_second() + offset).unwrap();
        let listing = catalogue(&ctx, &server.url, until());
        Installed {
            name: "spam-score",
            version: Some(version),
        }
        .observation(&ctx, Some(&listing))
        .unwrap()
    };
    let first = check(0, "1.2.0-mailstack.1");
    assert_eq!(first.state, State::Ok);
    assert_eq!(
        first.fields[2].value,
        "Based on 1.2.0. Keep the local adaptation that checks the mail server's spam result."
    );
    assert_dated(&first, 0, 86400);
    // Compare the current local version even when the answer is cached.
    let before = check(86399, "1.1.0-mailstack.2");
    assert_eq!(before.state, State::Warning);
    assert_dated(&before, 0, 86400);
    for time in [86400, 89999] {
        let failed = check(time, "1.2.0-mailstack.1");
        assert_eq!(failed.state, State::Unknown);
        assert_eq!(failed.findings, ["The marketplace returned HTTP 503."]);
        assert_dated(&failed, 86400, 3600);
    }
    let retry = check(90000, "1.2.0-mailstack.1");
    assert_eq!(retry.state, State::Warning);
    assert_eq!(retry.fields[1].value, "1.3.0");
    assert_dated(&retry, 90000, 86400);
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn missing_invalid_and_withdrawn_offers_cannot_report_success_or_an_update() {
    let mut data = vec![
        plugin("preview", "2.0.0-rc.2"),
        plugin("invalid", "bad"),
        plugin("good", "1.9.0"),
    ];
    for (name, key, value) in [
        ("beta", "channel", json!("beta")),
        ("withdrawn", "yanked", json!({"at":"today"})),
    ] {
        let mut row = plugin(name, "2.0.0");
        row["latest"][key] = value;
        data.push(row);
    }
    let mut suspended = plugin("suspended", "2.0.0");
    suspended["status"] = json!("suspended");
    data.push(suspended);
    let server = serve(vec![page(1, data.len(), &data)]);
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let runner = Canned(String::new());
    let ctx = context(&config, &runner);
    let listing = catalogue(&ctx, &server.url, until());
    for name in [
        "preview",
        "invalid",
        "beta",
        "withdrawn",
        "suspended",
        "absent",
    ] {
        let card = Installed {
            name,
            version: Some("1.0.0"),
        }
        .observation(&ctx, Some(&listing))
        .unwrap();
        assert_eq!(card.state, State::Unknown, "{name}");
        assert_eq!(card.fields[1].value, Value::Null);
    }
    let card = |version| {
        Installed {
            name: "good",
            version,
        }
        .observation(&ctx, Some(&listing))
        .unwrap()
    };
    assert_eq!(card(Some("1.10.0")).state, State::Ok);
    assert_eq!(card(Some("1.9.0-rc.2")).state, State::Warning);
    assert_eq!(card(Some("1.9.0-mailstack.1")).state, State::Warning);
    assert_eq!(card(Some("1.09.0")).state, State::Unknown);
    assert_eq!(card(None).state, State::Unknown);
}

#[test]
fn bad_or_incomplete_pages_and_an_expired_budget_never_clear_a_warning() {
    let one = plugin("spam-score", "1.0.0");
    let server = serve(vec![
        page(1, 2, std::slice::from_ref(&one)),
        page(1, 2, &[one.clone(), one]),
        answer(200, "broken"),
        answer(404, "not here"),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let runner = Canned(String::new());
    let ctx = context(&config, &runner);
    for why in ["inconsistent", "repeated", "invalid", "404", "out of time"] {
        let deadline = if why == "out of time" {
            Instant::now()
        } else {
            until()
        };
        let list = catalogue(&ctx, &server.url, deadline);
        let card = Installed {
            name: "spam-score",
            version: Some("1.0.0"),
        }
        .observation(&ctx, Some(&list))
        .unwrap();
        assert_eq!(card.state, State::Unknown);
        assert!(card.findings[0].contains(why), "{:?}", card.findings);
    }
    assert_eq!(server.requests().len(), 4);
}
