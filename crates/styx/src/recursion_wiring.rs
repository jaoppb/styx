//! What the pool's recursor members are built from: their merged `[recursion]` settings, the
//! root hints they name, and the stores all of them share.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use styx_core::{SystemClock, UpstreamId};
use styx_net::Do53Client;
use styx_recursion::application::config::{RecursionConfig, RecursionSection};
use styx_recursion::application::recursor::{Recursor, RecursorPorts};
use styx_recursion::domain::root_hints::RootHints;
use styx_recursion::infrastructure::do53_transport::{Do53Transport, DNS_PORT};
use styx_recursion::infrastructure::infra_cache::MemoryInfraCache;
use styx_recursion::infrastructure::sinks::DiagnosticsStore;
use styx_resolution::PoolConfig;

use crate::dnssec::{PushedReferrals, ReferralSink};
use crate::upstream::ProductionRecursor;

/// Validated per-member recursion settings, each unique root-hints file loaded once,
/// the diagnostics store the admin/web layer will read (Phase 11), shared by every
/// recursor and keyed by member, and the store the DNSSEC validator reads the DS RRsets of
/// the recursors' referrals from, with the sink every recursor pushes them to.
pub struct RecursionWiring {
    configs: BTreeMap<String, RecursionConfig>,
    hints: HashMap<PathBuf, RootHints>,
    diagnostics: Arc<DiagnosticsStore>,
    chain_material: Arc<PushedReferrals<SystemClock>>,
    referral_sink: Arc<ReferralSink<SystemClock>>,
}

impl RecursionWiring {
    /// Validates every recursor's merged settings and per-query timeouts before touching
    /// disk, then canonicalises paths and loads each distinct root-hints file once. A
    /// missing or unparseable file is a startup error, like any other invalid
    /// configuration: failing loudly beats a pool that silently lost its recursor.
    pub async fn load(
        section: RecursionSection,
        pool_config: &PoolConfig,
        query_timeout: Duration,
        clock: &Arc<SystemClock>,
    ) -> anyhow::Result<Self> {
        let recursors = pool_config.recursor_names();
        let mut configs = section.validate(&recursors, query_timeout)?;
        let mut hints = HashMap::new();
        for (name, config) in &mut configs {
            let canonical = tokio::fs::canonicalize(&config.root_hints)
                .await
                .with_context(|| {
                    format!("failed to load root hints for recursor member '{name}'")
                })?;
            config.root_hints = canonical;
            if hints.contains_key(&config.root_hints) {
                continue;
            }
            let loaded = RootHints::from_config_path(&config.root_hints)
                .await
                .with_context(|| {
                    format!("failed to load root hints for recursor member '{name}'")
                })?;
            hints.insert(config.root_hints.clone(), loaded);
        }
        let mut roots = hints.values();
        let first = roots.next();
        let uniform_roots = roots.all(|loaded| Some(loaded) == first);
        let chain_material = Arc::new(PushedReferrals::new(Arc::clone(clock)));
        let referral_sink = if uniform_roots {
            ReferralSink::Kept(Arc::clone(&chain_material))
        } else {
            tracing::info!(
                "recursors start from different root servers; the DNSSEC validator asks the \
                 pool for every DS instead of using their referrals"
            );
            ReferralSink::Discarded
        };
        Ok(Self {
            configs,
            hints,
            diagnostics: Arc::new(DiagnosticsStore::new()),
            chain_material,
            referral_sink: Arc::new(referral_sink),
        })
    }

    /// The merged settings and the loaded root hints the recursor `id` is built from.
    fn member(&self, id: &UpstreamId) -> anyhow::Result<MemberRecursion<'_>> {
        let config = self
            .configs
            .get(id.as_str())
            .with_context(|| format!("missing validated recursion config for '{id}'"))?;
        let hints = self
            .hints
            .get(&config.root_hints)
            .with_context(|| format!("missing loaded root hints for '{id}'"))?;
        Ok(MemberRecursion { config, hints })
    }

    /// The store the recursors' referrals are kept in, which the DNSSEC validator reads.
    pub fn chain_material(&self) -> Arc<PushedReferrals<SystemClock>> {
        Arc::clone(&self.chain_material)
    }

    /// The recursor the pool member `id` answers through.
    pub fn recursor(
        &self,
        id: UpstreamId,
        clock: &Arc<SystemClock>,
    ) -> anyhow::Result<ProductionRecursor> {
        let MemberRecursion { config, hints } = self.member(&id)?;
        let client = Do53Client::new(config.udp_timeout, config.tcp_timeout, Arc::clone(clock));
        Ok(Recursor::new(
            id,
            config.settings(),
            hints,
            RecursorPorts {
                clock: Arc::clone(clock),
                transport: Arc::new(Do53Transport::new(client, DNS_PORT)),
                diagnostics: Arc::clone(&self.diagnostics),
                chain_material: Arc::clone(&self.referral_sink),
                infra: Arc::new(MemoryInfraCache::new(config.capacity)),
            },
        ))
    }
}

/// What one recursor member is built from.
struct MemberRecursion<'wiring> {
    config: &'wiring RecursionConfig,
    hints: &'wiring RootHints,
}

#[cfg(test)]
#[path = "recursion_wiring_tests.rs"]
mod tests;
