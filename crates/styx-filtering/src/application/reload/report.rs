//! Reload trigger, report types, and ADR 0033 post-reload summary logging.

use std::fmt;
use std::time::Duration;

use crate::domain::adlist::{AdlistId, AdlistSource, StaleMarker};

/// Why a filtering reload ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadTrigger {
    /// Initial ingest after startup.
    Boot,
    /// Operator-initiated reload.
    Manual,
    /// Periodic background refresh.
    Scheduled,
    /// Manual allow/block rule change.
    RuleEdit,
}

impl fmt::Display for ReloadTrigger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Boot => f.write_str("boot"),
            Self::Manual => f.write_str("manual"),
            Self::Scheduled => f.write_str("scheduled"),
            Self::RuleEdit => f.write_str("rule_edit"),
        }
    }
}

/// Summary of one adlist currently carrying a [`StaleMarker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleListSummary {
    /// List identifier.
    pub id: AdlistId,
    /// List source (URL or file path).
    pub source: AdlistSource,
    /// Recorded staleness details.
    pub marker: StaleMarker,
}

/// Observable outcome of a reload or initial publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    /// What triggered this reload.
    pub trigger: ReloadTrigger,
    /// Total number of configured adlists.
    pub configured_lists: usize,
    /// Number of configured adlists that currently have a good copy in force.
    pub lists_with_good_copy: usize,
    /// Lists whose latest ingest was rejected.
    pub stale_lists: Vec<StaleListSummary>,
    /// Number of domain rules compiled into the active snapshot.
    pub domain_rules: usize,
    /// `true` when the active snapshot contains no rules at all.
    pub matcher_is_empty: bool,
    /// Wall-clock duration of the reload operation.
    pub duration: Duration,
}

fn format_stale_lists(stale: &[StaleListSummary]) -> String {
    stale
        .iter()
        .map(|entry| format!("{} (id={})", entry.source, entry.id))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn log_reload_status(report: &ReloadReport) {
    let all_lists_failed = report.configured_lists > 0 && report.lists_with_good_copy == 0;
    if report.matcher_is_empty || all_lists_failed {
        let failed = format_stale_lists(&report.stale_lists);
        tracing::error!(
            trigger = %report.trigger,
            configured_lists = report.configured_lists,
            lists_with_good_copy = report.lists_with_good_copy,
            domain_rules = report.domain_rules,
            failed_lists = %failed,
            "filtering is degraded: matcher is empty or no configured adlist has a good copy"
        );
    } else if !report.stale_lists.is_empty() {
        let stale = format_stale_lists(&report.stale_lists);
        tracing::warn!(
            trigger = %report.trigger,
            configured_lists = report.configured_lists,
            lists_with_good_copy = report.lists_with_good_copy,
            stale_lists = %stale,
            "filtering reloaded with stale adlist(s)"
        );
    }

    tracing::info!(
        trigger = %report.trigger,
        configured_lists = report.configured_lists,
        lists_with_good_copy = report.lists_with_good_copy,
        stale_lists = report.stale_lists.len(),
        domain_rules = report.domain_rules,
        matcher_is_empty = report.matcher_is_empty,
        duration_ms = report.duration.as_millis(),
        "filtering snapshot reloaded"
    );
}
