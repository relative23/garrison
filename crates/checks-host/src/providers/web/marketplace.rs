//! One independent observation per plugin. A pending update for one plugin
//! must never mask another or change the result of the local integrity check.

use std::fmt::Write;
use std::time::Instant;

use garrison_core::modules::ModuleId;
use garrison_core::observations::{Evidence, Field, Format, Observation, Required, State};
use garrison_core::version;

use super::directory::{Catalogue, ORIGIN, Release, catalogue};
use crate::context::{Context, ProviderError, Report};
use crate::kept::Kept;

pub(super) struct Installed<'a> {
    pub name: &'a str,
    /// Only a uniquely registered plugin whose bundle matched its hash.
    pub version: Option<&'a str>,
}

pub(super) fn id(name: &str) -> String {
    format!("bulwark.release.{name}")
}

const PRESERVE: &str = "Keep the local adaptation that checks the mail server's spam result.";

impl<'a> Installed<'a> {
    fn title(&self) -> &str {
        match self.name {
            "spam-score" => "Spam Score",
            "external-link-warning" => "External Link Warning",
            name => name,
        }
    }

    /// The local revision of Spam Score is based on a released version.
    /// Treating its suffix as a pre-release would offer the base build again.
    fn local_base(&self) -> Option<&'a str> {
        if self.name != "spam-score" {
            return None;
        }
        let (base, revision) = self.version?.split_once("-mailstack.")?;
        (!revision.is_empty()
            && revision.bytes().all(|c| c.is_ascii_digit())
            && version::prerelease(base) == Some(false))
        .then_some(base)
    }

    fn compare(&self, release: &Release) -> Result<Option<String>, &'static str> {
        let installed = self.version.ok_or("The installed version is unknown.")?;
        let base = self.local_base();
        match version::newer(&release.version, base.unwrap_or(installed)) {
            Some(true) => {
                let mut message = format!("{} available (installed {installed}).", release.version);
                if base.is_some() {
                    message.push(' ');
                    message.push_str(PRESERVE);
                }
                if let Some(min) = &release.min_app_version {
                    let _ = write!(message, " Minimum Bulwark version {min}.");
                }
                if let Some(max) = &release.max_app_version {
                    let _ = write!(message, " Maximum Bulwark version {max}.");
                }
                Ok(Some(message))
            }
            Some(false) => Ok(None),
            None => Err("The installed plugin version cannot be compared."),
        }
    }

    fn observation(
        &self,
        context: &Context<'_>,
        listing: Option<&Kept<Catalogue>>,
    ) -> Result<Observation, ProviderError> {
        let offer = listing
            .filter(|_| self.version.is_some())
            .ok_or("No verified installed version. Check the Webmail plugins card.")
            .and_then(|list| list.answer.latest(self.name));
        let (state, findings) = match offer.and_then(|release| self.compare(release)) {
            Ok(Some(message)) => (State::Warning, vec![message]),
            Ok(None) => (State::Ok, vec![]),
            Err(problem) => (State::Unknown, vec![problem.to_owned()]),
        };
        let latest = offer.ok();
        let mut fields = vec![
            Field::text("Installed", self.version),
            Field::text("Stable release", latest.map(|r| r.version.as_str())),
        ];
        if let Some(base) = self.local_base() {
            fields.push(Field::text(
                "Local adaptation",
                format!("Based on {base}. {PRESERVE}"),
            ));
        }
        if let Some(release) = latest {
            if let Some(min) = &release.min_app_version {
                fields.push(Field::text("Minimum Bulwark version", min.as_str()));
            }
            if let Some(max) = &release.max_app_version {
                fields.push(Field::text("Maximum Bulwark version", max.as_str()));
            }
        }
        if let Some(listing) = listing {
            fields.push(Field::new(
                "Marketplace checked",
                listing.asked(),
                Format::Datetime,
            ));
        }
        let mut card = Observation::new(Required {
            id: &id(self.name),
            provider: "bulwark",
            title: self.title(),
            modules: [ModuleId::Spam, ModuleId::Services],
            evidence: Evidence::Probe,
            state,
            checked_at: &context.checked_at(),
            source: ORIGIN,
        })?
        .with_scope(
            "Stable releases in the Bulwark marketplace. Check compatibility before installing.",
        )
        .with_fields(fields)
        .with_findings(findings);
        if let Some(release) = latest {
            card.value.insert(
                "availableVersion".to_owned(),
                release.version.clone().into(),
            );
        }
        Ok(match listing {
            Some(list) if self.version.is_some() => list.dated(card),
            _ => card,
        })
    }
}

pub(super) fn append(
    context: &Context<'_>,
    until: Instant,
    installed: &[Installed<'_>],
    report: &mut Report,
) -> Result<(), ProviderError> {
    let list = installed
        .iter()
        .any(|item| item.version.is_some())
        .then(|| catalogue(context, ORIGIN, until));
    for plugin in installed {
        report
            .observations
            .push(plugin.observation(context, list.as_ref())?);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
