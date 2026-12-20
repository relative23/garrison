//! Fetch the public list on a fixed origin. No installed name, version or
//! registry URL goes into a request. Only version numbers enter the cache.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use garrison_checks::fetch::{self, Needs, Request};
use garrison_core::version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::Context;
use crate::kept::{Kept, cached};

pub(super) const ORIGIN: &str = "https://extensions.bulwarkmail.org";
const DAY: i64 = 86400;
const RETRY: i64 = 3600;
const PAGES: usize = 10;
const PER_PAGE: usize = 50;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Release {
    pub version: String,
    pub min_app_version: Option<String>,
    pub max_app_version: Option<String>,
}

impl Release {
    fn valid(&self) -> bool {
        let version_number = |text: &str| text.len() <= 64 && super::is_version(text);
        version_number(&self.version)
            && version::prerelease(&self.version) == Some(false)
            && self.min_app_version.as_deref().is_none_or(version_number)
            && self.max_app_version.as_deref().is_none_or(version_number)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Catalogue {
    releases: BTreeMap<String, Release>,
    problem: Option<String>,
}

impl Catalogue {
    pub(super) fn latest(&self, name: &str) -> Result<&Release, &str> {
        if let Some(problem) = &self.problem {
            return Err(problem);
        }
        self.releases
            .get(name)
            .filter(|r| r.valid())
            .ok_or("The marketplace lists no usable stable release for this plugin.")
    }
}

#[derive(Deserialize)]
struct Page {
    data: Vec<Value>,
    meta: Meta,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    page: usize,
    per_page: usize,
    total: usize,
}

/// Keep only active stable offers. The summary describes availability,
/// not package authenticity. Bulwark verifies signatures at install time.
fn offered(row: &Value) -> Option<Release> {
    let latest = row.get("latest")?;
    if row["type"] != "plugin"
        || row["status"] != "approved"
        || latest["channel"] != "stable"
        || !latest.get("yanked")?.is_null()
    {
        return None;
    }
    let release = Release::deserialize(latest).ok()?;
    release.valid().then_some(release)
}

fn read(api: &str, until: Instant) -> Result<BTreeMap<String, Release>, String> {
    let mut releases = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut total = None;
    let roots = fetch::roots();
    for page in 1..=PAGES {
        if Instant::now() >= until {
            return Err("The marketplace check ran out of time.".to_owned());
        }
        let url = format!(
            "{api}/api/v2/extensions?type=plugin&channel=stable&perPage={PER_PAGE}&page={page}"
        );
        let request = Request {
            method: "GET",
            url: &url,
            headers: &[],
            body: &[],
            needs: Needs::Whole,
        };
        let response = fetch::send_until(&request, &roots, until)
            .map_err(|why| format!("The marketplace did not answer. {why}"))?;
        if response.status != 200 {
            return Err(format!(
                "The marketplace returned HTTP {}.",
                response.status
            ));
        }
        if response.cut.is_some() {
            return Err("The marketplace response was cut short.".to_owned());
        }
        let Page { data, meta } = serde_json::from_str(&response.body)
            .map_err(|_| "The marketplace returned an invalid plugin list.")?;
        let count = *total.get_or_insert(meta.total);
        if meta.page != page
            || meta.per_page != PER_PAGE
            || meta.total != count
            || data.len() != count.saturating_sub(seen.len()).min(PER_PAGE)
        {
            return Err("The marketplace returned inconsistent pages.".to_owned());
        }
        for row in data {
            let name = row["slug"]
                .as_str()
                .ok_or("Missing marketplace plugin ID.")?;
            if !super::identifier(name) || !seen.insert(name.to_owned()) {
                return Err("Invalid or repeated marketplace plugin ID.".to_owned());
            }
            if let Some(offer) = offered(&row) {
                releases.insert(name.to_owned(), offer);
            }
        }
        if seen.len() == count {
            return Ok(releases);
        }
    }
    Err("The marketplace list exceeds the page limit.".to_owned())
}

pub(super) fn catalogue(context: &Context<'_>, api: &str, until: Instant) -> Kept<Catalogue> {
    cached(
        context,
        "bulwark.marketplace",
        |_, result: &Catalogue| if result.problem.is_some() { RETRY } else { DAY },
        |_| match read(api, until) {
            Ok(releases) => Catalogue {
                releases,
                problem: None,
            },
            Err(why) => Catalogue {
                releases: BTreeMap::new(),
                problem: Some(why),
            },
        },
    )
}
