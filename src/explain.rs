//! `cargo depcheck explain <crate>` — the full derivation of one crate's
//! score, plus what pulls it in and what would lower it.
//!
//! The ranked report answers "what first?"; it deliberately shows one line
//! per signal to stay short. That leaves two questions it cannot answer, both
//! of which block acting on a finding: *why* is this number what it is, and
//! *which of my own dependencies* dragged this crate in. A score you can't
//! interrogate is a score you're asked to trust, so this command exists to
//! make the whole calculation, and the graph behind it, inspectable.

use std::fmt::Write as _;

use anyhow::Result;
use colored::Colorize;
use jiff::Timestamp;
use rustsec::Database;
use semver::Version;
use serde::Serialize;

use crate::cli::{Args, OutputFormat};
use crate::graph::{self, KindOptions, NodeKind, PathStep};
use crate::registry::Metadata;
use crate::report::Finding;
use crate::score::{self, RiskLevel};
use crate::{advisories, analyze};

/// Version of the `explain --format json` payload. Independent of the report
/// schema: this is a different document with a different shape, and tying it
/// to the report's version would imply changes to one affect the other.
const EXPLAIN_SCHEMA_VERSION: u32 = 1;

pub async fn run(args: &Args, crate_spec: &str, max_paths: usize) -> Result<()> {
    let format = match args.output_format() {
        Ok(format) => format,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };
    if matches!(format, OutputFormat::Sarif) {
        eprintln!(
            "error: --format sarif describes findings across a project, not one crate's score; \
             use --format json or the default human output with `explain`"
        );
        std::process::exit(2);
    }
    // A single-crate explanation has no ranked list to compare or limit.
    // Allow --fail-on because CI jobs can set CARGO_DEPCHECK_FAIL_ON globally.
    for (provided, flag) in [
        (args.baseline.is_some(), "--baseline"),
        (args.write_baseline.is_some(), "--write-baseline"),
        (args.top.is_some(), "--top"),
    ] {
        if provided {
            eprintln!("error: {flag} cannot be used with explain");
            std::process::exit(2);
        }
    }
    let target = match ExplainTarget::parse(crate_spec) {
        Ok(target) => target,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    let machine_readable = format.is_machine_readable();
    let now = Timestamp::now();
    let analysis = analyze::run(args, machine_readable, now).await?;

    // Bare names explain every resolved version of the crate (worst first);
    // `name@version` narrows both score lookup and path search to that version.
    let matches = match select_findings(&target, &analysis.all_findings) {
        Selection::Matched(matches) => matches,
        Selection::CrateNotFound => report_not_found(&target.name, &analysis.all_findings),
        Selection::VersionNotFound { available } => report_version_not_found(&target, &available),
        Selection::AmbiguousSource { sources } => report_ambiguous_source(&target, &sources),
    };

    let kinds = KindOptions {
        include_build: args.include_build,
        include_dev: args.include_dev,
    };
    let paths = graph::dependency_paths(
        &analysis.metadata,
        kinds,
        &args.packages,
        &target.name,
        target.version.as_ref(),
        max_paths,
    )?;

    let explanations: Vec<Explanation> = matches
        .iter()
        .map(|finding| {
            Explanation::build(
                finding,
                finding.node.registry_metadata(&analysis.meta_map),
                analysis.db.as_ref(),
                now,
                analysis.threshold,
                analysis.ignored_names.contains(&target.name),
            )
        })
        .collect();

    match format {
        OutputFormat::Json => {
            let payload = JsonExplain {
                schema_version: EXPLAIN_SCHEMA_VERSION,
                tool_version: env!("CARGO_PKG_VERSION"),
                generated_at: now.to_string(),
                crate_name: target.name.clone(),
                threshold: analysis.threshold,
                resolved: explanations.iter().map(Explanation::to_json).collect(),
                paths: paths
                    .iter()
                    .map(|path| json_path(path.as_slice()))
                    .collect(),
            };
            crate::write_report(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
        }
        // Markdown shares the human layout: the derivation is a short list of
        // labelled numbers, which reads correctly as an indented code block
        // in a comment and needs no table.
        OutputFormat::Human | OutputFormat::Markdown => {
            let mut out = String::new();
            for (index, explanation) in explanations.iter().enumerate() {
                if index > 0 {
                    writeln!(out).unwrap();
                }
                explanation.write_human(&mut out);
            }
            let display = target.display();
            write_paths(&mut out, &display, &paths, max_paths);
            crate::write_report(&out)?;
        }
        OutputFormat::Sarif => unreachable!("rejected above"),
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExplainTarget {
    name: String,
    version: Option<Version>,
}

impl ExplainTarget {
    fn parse(spec: &str) -> Result<Self, String> {
        if spec.trim().is_empty() {
            return Err(
                "crate selector cannot be empty; pass <name> or <name>@<version>".to_string(),
            );
        }
        if spec.contains("://") || spec.contains('#') {
            return Err(format!(
                "full Cargo package ID URL selectors are not supported: `{spec}`; \
                 pass <name> or <name>@<version>"
            ));
        }
        match spec.split_once('@') {
            None => Ok(Self {
                name: spec.to_string(),
                version: None,
            }),
            Some(("", _)) => Err(format!(
                "invalid crate selector `{spec}`: missing crate name before `@`"
            )),
            Some((name, "")) => Err(format!(
                "invalid crate selector `{spec}`: missing version after `@` \
                 (expected `{name}@<version>`)"
            )),
            Some((name, version_str)) => {
                let version = Version::parse(version_str).map_err(|_| {
                    format!(
                        "invalid version `{version_str}` in selector `{spec}`: \
                         expected an exact semantic version like `{name}@1.0.0`"
                    )
                })?;
                Ok(Self {
                    name: name.to_string(),
                    version: Some(version),
                })
            }
        }
    }

    fn display(&self) -> String {
        match &self.version {
            Some(version) => format!("{}@{version}", self.name),
            None => self.name.clone(),
        }
    }
}

enum Selection<'a> {
    Matched(Vec<&'a Finding>),
    CrateNotFound,
    VersionNotFound { available: Vec<Version> },
    AmbiguousSource { sources: Vec<String> },
}

fn select_findings<'a>(target: &ExplainTarget, all: &'a [Finding]) -> Selection<'a> {
    let by_name: Vec<&Finding> = all
        .iter()
        .filter(|finding| finding.node.name == target.name)
        .collect();
    if by_name.is_empty() {
        return Selection::CrateNotFound;
    }
    let Some(requested) = &target.version else {
        return Selection::Matched(by_name);
    };
    let matches: Vec<&Finding> = by_name
        .iter()
        .copied()
        .filter(|finding| &finding.node.version == requested)
        .collect();
    if matches.is_empty() {
        let mut available: Vec<Version> = by_name.iter().map(|f| f.node.version.clone()).collect();
        available.sort();
        available.dedup();
        return Selection::VersionNotFound { available };
    }
    if matches.len() > 1 {
        let mut sources: Vec<String> = matches.iter().map(|f| f.node.source.clone()).collect();
        sources.sort();
        return Selection::AmbiguousSource { sources };
    }
    Selection::Matched(matches)
}

/// A crate name that isn't in the graph is almost always a typo or a crate
/// that only appears as a dev/build dependency — both worth saying out loud,
/// since "not found" alone leaves the user guessing which it was.
fn report_not_found(crate_name: &str, all: &[Finding]) -> ! {
    eprintln!("error: {crate_name} is not in this project's analyzed dependency graph");

    let mut near: Vec<&str> = all
        .iter()
        .map(|f| f.node.name.as_str())
        .filter(|name| {
            name.contains(crate_name)
                || crate_name.contains(*name)
                || name.replace('-', "_") == crate_name.replace('-', "_")
        })
        .collect();
    near.sort_unstable();
    near.dedup();
    if !near.is_empty() {
        eprintln!("  did you mean: {}", near.join(", "));
    }
    eprintln!(
        "  build-script and dev-only dependencies are excluded unless you pass \
         --include-build / --include-dev"
    );
    std::process::exit(2);
}

fn report_version_not_found(target: &ExplainTarget, available: &[Version]) -> ! {
    let versions: Vec<String> = available.iter().map(ToString::to_string).collect();
    eprintln!(
        "error: {} is not in this project's analyzed dependency graph",
        target.display()
    );
    eprintln!(
        "  available versions of {}: {}",
        target.name,
        versions.join(", ")
    );
    eprintln!(
        "  build-script and dev-only dependencies are excluded unless you pass \
         --include-build / --include-dev"
    );
    std::process::exit(2);
}

fn report_ambiguous_source(target: &ExplainTarget, sources: &[String]) -> ! {
    let version = target
        .version
        .as_ref()
        .expect("ambiguity only occurs when selecting an explicit version");
    eprintln!(
        "error: {} is ambiguous: {} resolved packages match from different sources",
        target.display(),
        sources.len()
    );
    for source in sources {
        eprintln!("  - {} {version} ({source})", target.name);
    }
    eprintln!(
        "  full Cargo URL selectors are not supported; run `cargo depcheck explain {}` \
         to see all resolved copies",
        target.name
    );
    std::process::exit(2);
}

struct Explanation {
    name: String,
    version: Version,
    is_direct: bool,
    kind: NodeKind,
    level: RiskLevel,
    total: f64,
    security: f64,
    version_lag: f64,
    maintenance: f64,
    graph_multiplier: f64,
    transitive_dependent_count: usize,
    dependent_count: usize,
    security_detail: String,
    version_lag_detail: String,
    maintenance_detail: String,
    threshold: f64,
    ignored: bool,
    /// What the score would become at a newer version — a real re-scoring at
    /// that version, not an estimate.
    projections: Vec<Projection>,
}

struct Projection {
    label: &'static str,
    version: Version,
    total: f64,
    level: RiskLevel,
}

impl Explanation {
    fn build(
        finding: &Finding,
        meta: Option<&Metadata>,
        db: Option<&Database>,
        now: Timestamp,
        threshold: f64,
        ignored: bool,
    ) -> Self {
        let risk = &finding.risk;
        let node = &finding.node;

        let security_detail = if !node.is_registry() {
            "RustSec and crates.io yank checks do not apply to this source".to_owned()
        } else {
            let advisory_status = if !finding.advisories.is_empty() {
                let ids: Vec<String> = finding
                    .advisories
                    .iter()
                    .map(crate::report::advisory_label)
                    .collect();
                format!(
                    "{} ({})",
                    crate::plural(ids.len(), "advisory", "advisories"),
                    ids.join(", ")
                )
            } else if db.is_some() {
                "no advisories".to_owned()
            } else {
                "advisories not checked this run".to_owned()
            };
            let yank_status = match meta {
                None => "yank status unknown",
                Some(m) if m.is_yanked(&node.version) => "yanked on crates.io",
                Some(_) => "not yanked",
            };
            format!("{advisory_status}, {yank_status}")
        };

        let version_lag_detail = match meta {
            Some(meta) => {
                let latest = meta.latest_stable();
                if &node.version >= latest {
                    format!("up to date ({latest} is the latest stable)")
                } else {
                    let (breaking, compatible, patch) =
                        score::lag_components(&node.version, latest);
                    let (count, adjective) = if breaking > 0 {
                        (breaking, "breaking")
                    } else if compatible > 0 {
                        (compatible, "compatible")
                    } else {
                        (patch, "patch")
                    };
                    format!(
                        "{count} {adjective} {} behind ({} → {latest})",
                        crate::plural(count as usize, "release", "releases"),
                        node.version
                    )
                }
            }
            None if node.is_registry() => "registry metadata unavailable".to_string(),
            None => "not a registry crate; no published versions to compare".to_string(),
        };

        let maintenance_detail = match meta.and_then(|m| m.updated_at) {
            Some(published) => {
                let days = now.duration_since(published).as_secs() / 86400;
                format!("latest release across all versions published {days} days ago")
            }
            None => "no publish history available".to_string(),
        };

        // Re-score at each candidate upgrade target with the same advisory
        // database and registry metadata the real run used, so a projection
        // reflects advisories that do (or don't) apply to that version rather
        // than assuming an upgrade only cancels version lag.
        let mut projections = Vec::new();
        if let Some(meta) = meta {
            let mut targets: Vec<(&'static str, Version)> = Vec::new();
            if let Some(compatible) = meta.latest_compatible(&node.version) {
                targets.push(("within its compatibility line", compatible.clone()));
            }
            let latest = meta.latest_stable();
            if latest > &node.version && !targets.iter().any(|(_, version)| version == latest) {
                targets.push(("at the latest stable", latest.clone()));
            }

            for (label, version) in targets {
                let mut projected_node = node.clone();
                projected_node.version = version.clone();
                let projected_advisories = db
                    .map(|database| advisories::lookup(database, &node.name, &version))
                    .unwrap_or_default();
                let projected =
                    score::compute(&projected_node, Some(meta), &projected_advisories, now);
                projections.push(Projection {
                    label,
                    version,
                    total: projected.total,
                    level: projected.level,
                });
            }
        }

        Self {
            name: node.name.clone(),
            version: node.version.clone(),
            is_direct: node.is_direct,
            kind: node.kind,
            level: risk.level,
            total: risk.total,
            security: risk.security,
            version_lag: risk.version_lag,
            maintenance: risk.maintenance,
            graph_multiplier: risk.graph_multiplier,
            transitive_dependent_count: node.transitive_dependent_count,
            dependent_count: node.dependent_count,
            security_detail,
            version_lag_detail,
            maintenance_detail,
            threshold,
            ignored,
            projections,
        }
    }

    fn write_human(&self, out: &mut String) {
        let rounded = score::rounded(self.total);
        let heading = format!("{} {}", self.name, self.version);
        writeln!(
            out,
            "{}  score {} {}",
            heading.bold(),
            format!("{rounded:.1}").bold(),
            level_tag(self.level),
        )
        .unwrap();

        let mut facts = vec![if self.is_direct {
            "direct dependency".to_string()
        } else {
            format!(
                "transitive dependency ({} direct {} in your graph)",
                self.dependent_count,
                crate::plural(self.dependent_count, "dependent", "dependents")
            )
        }];
        match self.kind {
            NodeKind::Build => facts.push("build-time only (never shipped)".into()),
            NodeKind::Dev => facts.push("dev-only (never shipped)".into()),
            NodeKind::Normal => {}
        }
        if self.ignored {
            facts.push("suppressed by an ignore rule — shown here anyway".into());
        }
        if rounded < self.threshold {
            facts.push(format!(
                "below your display threshold of {}",
                trim_float(self.threshold)
            ));
        }
        writeln!(out, "  {}", facts.join(" · ").dimmed()).unwrap();
        writeln!(out).unwrap();

        // The formula first, then each term: the point of this command is
        // that the total is arithmetic on four visible numbers, not a verdict.
        writeln!(
            out,
            "  score = (security {} + version lag {} + maintenance {}) × {} graph weight",
            format!("{:.1}", self.security).cyan(),
            format!("{:.1}", self.version_lag).cyan(),
            format!("{:.1}", self.maintenance).cyan(),
            format!("{:.2}", self.graph_multiplier).cyan(),
        )
        .unwrap();
        writeln!(out).unwrap();

        write_row(out, "security", self.security, 50.0, &self.security_detail);
        write_row(
            out,
            "version lag",
            self.version_lag,
            25.0,
            &self.version_lag_detail,
        );
        write_row(
            out,
            "maintenance",
            self.maintenance,
            15.0,
            &self.maintenance_detail,
        );
        writeln!(
            out,
            "    {:<13} {:>10}   relied on by {} {} in your graph, directly or transitively",
            "graph weight",
            format!("×{:.2}", self.graph_multiplier),
            self.transitive_dependent_count,
            crate::plural(self.transitive_dependent_count, "crate", "crates"),
        )
        .unwrap();
        writeln!(out).unwrap();

        let base = self.security + self.version_lag + self.maintenance;
        writeln!(
            out,
            "    {:<13} {:>10}   ({:.1} × {:.2}, capped at 100)",
            "total",
            format!("{rounded:.1}"),
            base,
            self.graph_multiplier,
        )
        .unwrap();

        if !self.projections.is_empty() {
            writeln!(out).unwrap();
            writeln!(out, "  {}", "If you upgrade:".bold()).unwrap();
            for projection in &self.projections {
                let projected = score::rounded(projection.total);
                let direction = if projected < rounded {
                    format!("{rounded:.1} → {projected:.1}").green().to_string()
                } else {
                    format!("{rounded:.1} → {projected:.1}")
                };
                writeln!(
                    out,
                    "    {} {}  score {} {}",
                    projection.label,
                    projection.version,
                    direction,
                    level_tag(projection.level),
                )
                .unwrap();
            }
            writeln!(
                out,
                "    {}",
                "re-scored at that version against the same advisory database".dimmed()
            )
            .unwrap();
        }
    }

    fn to_json(&self) -> JsonResolved {
        JsonResolved {
            version: self.version.to_string(),
            score: score::rounded(self.total),
            level: self.level.as_str(),
            is_direct: self.is_direct,
            kind: self.kind.as_str(),
            ignored: self.ignored,
            components: JsonComponent {
                security: JsonSignal {
                    points: round1(self.security),
                    max: 50.0,
                    detail: self.security_detail.clone(),
                },
                version_lag: JsonSignal {
                    points: round1(self.version_lag),
                    max: 25.0,
                    detail: self.version_lag_detail.clone(),
                },
                maintenance: JsonSignal {
                    points: round1(self.maintenance),
                    max: 15.0,
                    detail: self.maintenance_detail.clone(),
                },
                // Two decimals, matching the human breakdown: this command
                // exists so the arithmetic can be checked by hand, and a
                // multiplier shown as 1.4 doesn't reproduce the total.
                graph_multiplier: round2(self.graph_multiplier),
                transitive_dependent_count: self.transitive_dependent_count,
                dependent_count: self.dependent_count,
            },
            projections: self
                .projections
                .iter()
                .map(|p| JsonProjection {
                    label: p.label,
                    version: p.version.to_string(),
                    score: score::rounded(p.total),
                    level: p.level.as_str(),
                })
                .collect(),
        }
    }
}

fn write_row(out: &mut String, label: &str, points: f64, max: f64, detail: &str) {
    writeln!(
        out,
        "    {label:<13} {:>10}   {detail}",
        format!("{points:.1} / {max:.0}"),
    )
    .unwrap();
}

fn write_paths(out: &mut String, crate_name: &str, paths: &[Vec<PathStep>], max_paths: usize) {
    writeln!(out).unwrap();
    if paths.is_empty() {
        writeln!(
            out,
            "  {}",
            "No dependency path found — this crate is not reachable from a workspace member \
             under the current --include-build / --include-dev settings."
                .dimmed()
        )
        .unwrap();
        return;
    }

    writeln!(
        out,
        "  {} ({} shown, shortest first):",
        "Pulled in by".bold(),
        paths.len()
    )
    .unwrap();
    for path in paths {
        let rendered: Vec<String> = path
            .iter()
            .enumerate()
            .map(|(index, step)| {
                let mut text = if index == 0 {
                    // The workspace member itself — the thing you own, and
                    // therefore the only hop you can act on directly.
                    step.name.clone().bold().to_string()
                } else {
                    format!("{} {}", step.name, step.version)
                };
                match step.kind {
                    NodeKind::Build => text.push_str(" [build]"),
                    NodeKind::Dev => text.push_str(" [dev]"),
                    NodeKind::Normal => {}
                }
                text
            })
            .collect();
        writeln!(out, "    {}", rendered.join(" → ")).unwrap();
    }
    if paths.len() == max_paths {
        writeln!(
            out,
            "    {}",
            "(more paths may exist; raise --max-paths to see them)".dimmed()
        )
        .unwrap();
    }
    writeln!(
        out,
        "    {}",
        format!("cargo tree -i {crate_name} shows the same relationships from Cargo's own view")
            .dimmed()
    )
    .unwrap();
}

fn level_tag(level: RiskLevel) -> String {
    match level {
        RiskLevel::Critical => "[CRITICAL]".red().bold().to_string(),
        RiskLevel::Warn => "[WARN]".yellow().to_string(),
        RiskLevel::Low => "[NOTICE]".to_string(),
    }
}

fn trim_float(value: f64) -> String {
    if value.fract().abs() < f64::EPSILON {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    }
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[derive(Serialize)]
struct JsonExplain {
    schema_version: u32,
    tool_version: &'static str,
    generated_at: String,
    #[serde(rename = "crate")]
    crate_name: String,
    threshold: f64,
    /// One entry per resolved version of the crate in this graph.
    resolved: Vec<JsonResolved>,
    paths: Vec<Vec<JsonPathStep>>,
}

#[derive(Serialize)]
struct JsonResolved {
    version: String,
    score: f64,
    level: &'static str,
    is_direct: bool,
    kind: &'static str,
    ignored: bool,
    components: JsonComponent,
    projections: Vec<JsonProjection>,
}

#[derive(Serialize)]
struct JsonComponent {
    security: JsonSignal,
    version_lag: JsonSignal,
    maintenance: JsonSignal,
    graph_multiplier: f64,
    transitive_dependent_count: usize,
    dependent_count: usize,
}

#[derive(Serialize)]
struct JsonSignal {
    points: f64,
    max: f64,
    detail: String,
}

#[derive(Serialize)]
struct JsonProjection {
    label: &'static str,
    version: String,
    score: f64,
    level: &'static str,
}

#[derive(Serialize)]
struct JsonPathStep {
    name: String,
    version: String,
    kind: &'static str,
}

fn json_path(path: &[PathStep]) -> Vec<JsonPathStep> {
    path.iter()
        .map(|step| JsonPathStep {
            name: step.name.clone(),
            version: step.version.to_string(),
            kind: step.kind.as_str(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::BaselineState;
    use crate::graph::DependencyNode;
    use crate::score::RiskScore;

    fn metadata(current: &str, latest: &str, days_old: i64, now: Timestamp) -> Metadata {
        let latest = Version::parse(latest).unwrap();
        let current = Version::parse(current).unwrap();
        let mut stable = vec![current.clone(), latest.clone()];
        stable.sort();
        stable.dedup();
        Metadata {
            newest_version: latest.clone(),
            max_stable_version: Some(latest),
            stable_versions: stable,
            updated_at: Some(now - jiff::SignedDuration::from_secs(days_old * 86400)),
            yanked_versions: Vec::new(),
        }
    }

    fn finding(name: &str, version: &str, total: f64, level: RiskLevel) -> Finding {
        Finding {
            node: DependencyNode {
                name: name.to_string(),
                version: Version::parse(version).unwrap(),
                is_direct: false,
                depth: 2,
                dependent_count: 3,
                transitive_dependent_count: 25,
                source: "crates.io".into(),
                kind: NodeKind::Normal,
            },
            risk: RiskScore {
                security: 0.0,
                version_lag: 25.0,
                maintenance: 7.0,
                graph_multiplier: 1.45,
                total,
                level,
            },
            advisories: Vec::new(),
            baseline_state: BaselineState::NotCompared,
        }
    }

    #[test]
    fn security_details_reflect_each_lookup_in_human_and_json_output() {
        let now: Timestamp = "2026-08-31T00:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("crates")).unwrap();
        let db = Database::open(dir.path()).unwrap();
        let mut item = finding("sample", "1.0.0", 0.0, RiskLevel::Low);
        let clean = metadata("1.0.0", "1.0.0", 5, now);
        let mut yanked = clean.clone();
        yanked.yanked_versions.push(item.node.version.clone());

        let check =
            |item: &Finding, meta: Option<&Metadata>, db: Option<&Database>, expected: &str| {
                let explanation = Explanation::build(item, meta, db, now, 40.0, false);
                let mut human = String::new();
                explanation.write_human(&mut human);
                assert!(human.contains(expected), "{human}");
                assert_eq!(explanation.to_json().components.security.detail, expected);
            };
        check(&item, Some(&clean), Some(&db), "no advisories, not yanked");
        check(&item, None, Some(&db), "no advisories, yank status unknown");
        check(
            &item,
            None,
            None,
            "advisories not checked this run, yank status unknown",
        );
        check(
            &item,
            Some(&yanked),
            None,
            "advisories not checked this run, yanked on crates.io",
        );
        for source in ["path:local", "git:fork", "registry:other"] {
            item.node.source = source.to_owned();
            check(
                &item,
                None,
                Some(&db),
                "RustSec and crates.io yank checks do not apply to this source",
            );
        }
    }

    #[test]
    fn the_human_breakdown_shows_every_term_of_the_formula() {
        colored::control::set_override(false);
        let now: Timestamp = "2026-08-31T00:00:00Z".parse().unwrap();
        let finding = finding("wasi", "0.11.1", 46.4, RiskLevel::Warn);
        let meta = metadata("0.11.1", "0.14.7", 342, now);
        let explanation = Explanation::build(&finding, Some(&meta), None, now, 40.0, false);

        let mut out = String::new();
        explanation.write_human(&mut out);

        assert!(out.contains("wasi 0.11.1"), "{out}");
        assert!(
            out.contains(
                "score = (security 0.0 + version lag 25.0 + maintenance 7.0) × 1.45 graph weight"
            ),
            "{out}"
        );
        assert!(
            out.contains("0.0 / 50"),
            "the security row must show its cap: {out}"
        );
        assert!(out.contains("25.0 / 25"), "{out}");
        assert!(out.contains("7.0 / 15"), "{out}");
        assert!(
            out.contains("3 breaking releases behind (0.11.1 → 0.14.7)"),
            "the lag detail must agree in number with its count: {out}"
        );
        assert!(out.contains("relied on by 25 crates"), "{out}");
        assert!(
            out.contains("(32.0 × 1.45, capped at 100)"),
            "the total line must show the arithmetic: {out}"
        );
    }

    #[test]
    fn a_projection_rescores_at_the_upgrade_target() {
        colored::control::set_override(false);
        let now: Timestamp = "2026-08-31T00:00:00Z".parse().unwrap();
        // 0.11.1 → 0.11.9 is a compatible move under Cargo's 0.y rule, so it
        // is offered as a projection and must land at a lower score: the lag
        // points go away while maintenance (a crate-level publish date) does
        // not.
        let finding = finding("wasi", "0.11.1", 46.4, RiskLevel::Warn);
        let meta = metadata("0.11.1", "0.11.9", 342, now);
        let explanation = Explanation::build(&finding, Some(&meta), None, now, 40.0, false);

        assert!(
            !explanation.projections.is_empty(),
            "a compatible upgrade target must be offered"
        );
        let projected = explanation.projections[0].total;
        assert!(
            projected < explanation.total,
            "projected {projected} must be below current {}",
            explanation.total
        );

        let mut out = String::new();
        explanation.write_human(&mut out);
        assert!(out.contains("If you upgrade:"), "{out}");
    }

    #[test]
    fn an_up_to_date_crate_offers_no_upgrade_projection() {
        colored::control::set_override(false);
        let now: Timestamp = "2026-08-31T00:00:00Z".parse().unwrap();
        let mut finding = finding("serde", "1.0.229", 6.0, RiskLevel::Low);
        finding.risk.version_lag = 0.0;
        let meta = metadata("1.0.229", "1.0.229", 20, now);
        let explanation = Explanation::build(&finding, Some(&meta), None, now, 40.0, false);

        assert!(explanation.projections.is_empty());
        let mut out = String::new();
        explanation.write_human(&mut out);
        assert!(out.contains("up to date"), "{out}");
        assert!(!out.contains("If you upgrade:"), "{out}");
    }

    #[test]
    fn a_crate_below_the_threshold_says_so_rather_than_looking_like_a_finding() {
        colored::control::set_override(false);
        let now: Timestamp = "2026-08-31T00:00:00Z".parse().unwrap();
        let finding = finding("quiet-crate", "1.0.0", 12.0, RiskLevel::Low);
        let meta = metadata("1.0.0", "1.0.0", 10, now);
        let explanation = Explanation::build(&finding, Some(&meta), None, now, 40.0, false);

        let mut out = String::new();
        explanation.write_human(&mut out);
        assert!(out.contains("below your display threshold of 40"), "{out}");
    }

    #[test]
    fn an_ignored_crate_is_explained_with_its_suppression_noted() {
        colored::control::set_override(false);
        let now: Timestamp = "2026-08-31T00:00:00Z".parse().unwrap();
        let finding = finding("openssl", "0.9.0", 88.0, RiskLevel::Critical);
        let meta = metadata("0.9.0", "0.10.0", 400, now);
        let explanation = Explanation::build(&finding, Some(&meta), None, now, 40.0, true);

        let mut out = String::new();
        explanation.write_human(&mut out);
        assert!(out.contains("suppressed by an ignore rule"), "{out}");
    }

    #[test]
    fn paths_render_the_workspace_member_first_and_label_edge_kinds() {
        colored::control::set_override(false);
        let paths = vec![vec![
            PathStep {
                name: "my-app".into(),
                version: Version::new(0, 1, 0),
                kind: NodeKind::Normal,
            },
            PathStep {
                name: "build-helper".into(),
                version: Version::new(1, 2, 0),
                kind: NodeKind::Build,
            },
            PathStep {
                name: "wasi".into(),
                version: Version::new(0, 11, 1),
                kind: NodeKind::Normal,
            },
        ]];

        let mut out = String::new();
        write_paths(&mut out, "wasi", &paths, 5);
        assert!(
            out.contains("my-app → build-helper 1.2.0 [build] → wasi 0.11.1"),
            "{out}"
        );
    }

    #[test]
    fn an_unreachable_crate_explains_the_kind_filters_instead_of_printing_nothing() {
        colored::control::set_override(false);
        let mut out = String::new();
        write_paths(&mut out, "cc", &[], 5);
        assert!(out.contains("--include-build"), "{out}");
    }

    #[test]
    fn explain_target_parses_bare_names_and_exact_name_at_version() {
        assert_eq!(
            ExplainTarget::parse("codec"),
            Ok(ExplainTarget {
                name: "codec".into(),
                version: None,
            })
        );
        assert_eq!(
            ExplainTarget::parse("codec@2.0.0"),
            Ok(ExplainTarget {
                name: "codec".into(),
                version: Some(Version::new(2, 0, 0)),
            })
        );
        assert_eq!(
            ExplainTarget::parse("codec@2.0.0-rc.1+build")
                .unwrap()
                .display(),
            "codec@2.0.0-rc.1+build"
        );
        for invalid in [
            "",
            "   ",
            "@1.0.0",
            "codec@",
            "codec@2.0",
            "codec@v2.0.0",
            "codec@1.0.0@2.0.0",
            "path+file:///tmp/old#codec@1.0.0",
            "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0",
        ] {
            assert!(
                ExplainTarget::parse(invalid).is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn select_findings_handles_bare_exact_missing_and_ambiguous_sources() {
        let mut v1_a = finding("codec", "1.0.0", 0.0, RiskLevel::Low);
        v1_a.node.source = "path:b".into();
        let mut v1_b = finding("codec", "1.0.0", 0.0, RiskLevel::Low);
        v1_b.node.source = "path:a".into();
        let mut v2 = finding("codec", "2.0.0", 0.0, RiskLevel::Low);
        v2.node.source = "path:c".into();
        let all = vec![v1_a, v1_b, v2];

        let bare = ExplainTarget::parse("codec").unwrap();
        match select_findings(&bare, &all) {
            Selection::Matched(found) => assert_eq!(found.len(), 3),
            _ => panic!("expected all versions for bare name"),
        }

        let exact_v2 = ExplainTarget::parse("codec@2.0.0").unwrap();
        match select_findings(&exact_v2, &all) {
            Selection::Matched(found) => {
                assert_eq!(found.len(), 1);
                assert_eq!(found[0].node.version, Version::new(2, 0, 0));
            }
            _ => panic!("expected single v2 match"),
        }

        let missing_ver = ExplainTarget::parse("codec@3.0.0").unwrap();
        match select_findings(&missing_ver, &all) {
            Selection::VersionNotFound { available } => {
                assert_eq!(
                    available,
                    vec![Version::new(1, 0, 0), Version::new(2, 0, 0)]
                );
            }
            _ => panic!("expected VersionNotFound"),
        }

        let ambiguous = ExplainTarget::parse("codec@1.0.0").unwrap();
        match select_findings(&ambiguous, &all) {
            Selection::AmbiguousSource { sources } => {
                assert_eq!(sources, vec!["path:a".to_string(), "path:b".to_string()]);
            }
            _ => panic!("expected AmbiguousSource"),
        }

        let missing_crate = ExplainTarget::parse("other@1.0.0").unwrap();
        assert!(matches!(
            select_findings(&missing_crate, &all),
            Selection::CrateNotFound
        ));
    }
}
