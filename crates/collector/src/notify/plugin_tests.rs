//! Exercise the real provider and notification path against a loopback ntfy topic.

use std::fs;

use garrison_testing::http::{answer, serve};
use serde_json::json;

use super::tests::{body, run};
use crate::context::Memory;
use crate::testing::{Canned, Remembered, config, context, now, table};

#[test]
fn plugin_alerts_preserve_the_local_change_and_announce_newer_offers_once() {
    let directory = tempfile::tempdir().unwrap();
    let folder = directory.path().join("plugins");
    fs::create_dir(&folder).unwrap();
    let ids = ["spam-score", "external-link-warning"];
    for id in ids {
        fs::write(folder.join(format!("{id}.js")), "abc").unwrap();
    }
    let install = |spam: &str, link: &str| {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let registry = json!({"plugins":[
            {"id":"spam-score","version":spam,"bundleHash":hash,"source":{"kind":"upload"}},
            {"id":"external-link-warning","version":link,"bundleHash":hash}
        ]});
        fs::write(folder.join("registry.json"), registry.to_string()).unwrap();
    };
    let config = config(directory.path());
    let runner = Canned(String::new());
    let memory = Remembered::default();
    let mut context = context(&config, &runner);
    context.memory = &memory;
    let provider = crate::build(&[table(&format!(
        "type = \"bulwark\"\nadmin_directory = \"{}\"\nplugins = [\"spam-score\",\"external-link-warning\"]",
        directory.path().display()
    ))]).unwrap().remove(0);
    let list = |spam: &str| {
        memory.keep(
            "bulwark.marketplace",
            &json!({
                "at":now().as_second(),
                "releases":{
                    "spam-score":{"version":spam},
                    "external-link-warning":{"version":"2.0.0"}
                }
            })
            .to_string(),
        );
    };
    let server = serve(vec![
        answer(200, "{}"),
        answer(503, "{}"),
        answer(200, "{}"),
        answer(200, "{}"),
    ]);
    let url = format!("{}/mailserver", server.url);
    let collect = || {
        let report = provider.collect(&context).unwrap();
        assert_eq!(report.observations.len(), 3);
        run(&url, &memory, &report.observations)
    };
    list("1.2.0");
    install("1.1.0-mailstack.1", "1.3.0");
    assert_eq!(collect().fields[2].value, serde_json::Value::Null);
    collect();
    collect();
    // A newer release needs its own notification even while the old one is pending.
    list("1.3.0");
    assert_eq!(collect().state, super::State::Ok);
    // A rejected delivery is retried and the accepted offer stays quiet.
    assert_ne!(collect().state, super::State::Ok);
    assert_eq!(collect().state, super::State::Ok);
    collect();
    install("1.3.0-mailstack.2", "2.0.0");
    collect();
    collect();
    let messages: Vec<_> = server
        .requests()
        .iter()
        .map(|request| body(request)["message"].clone())
        .collect();
    assert_eq!(messages.len(), 4);
    assert_eq!(messages[1], messages[2]);
    assert_eq!(
        [
            messages[0].clone(),
            messages[2].clone(),
            messages[3].clone()
        ],
        [
            "Warning: Spam Score: 1.2.0 available (installed 1.1.0-mailstack.1). Keep the local adaptation that checks the mail server's spam result.\nWarning: External Link Warning: 2.0.0 available (installed 1.3.0).",
            "Warning: Spam Score: 1.3.0 available (installed 1.1.0-mailstack.1). Keep the local adaptation that checks the mail server's spam result.",
            "In order again: Spam Score\nIn order again: External Link Warning",
        ]
    );
}
