//! The validator's chain source (Phase 06, 6d.2 and 6d.3): DS and DNSKEY RRsets asked of the
//! upstream pool on demand, the DS taken from a recursor's referral when one was pushed.
//!
//! Every query goes through the pool with DO=1 and CD=1 (the forwarder always sets both), so
//! a forwarder and a recursor are asked alike. An answer that comes back without the
//! RRSIGs or denial records DNSSEC requires — a forwarder that strips them, an upstream that
//! ignores DO — is a [`ChainSourceError`], which the validator turns into
//! `Indeterminate/ChainMaterialUnavailable`. It is never taken for an unsigned zone: that
//! conflation is the downgrade this split exists to prevent.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, Upstream};
use styx_dnssec::{
    ChainSource, ChainSourceError, Delegation, DenialProof, Nsec3IterationsCap, SignedRrset,
    TrustAnchors, ZoneCutMaterial,
};
use styx_proto::{Message, Name, Question, RData, RecordClass, RecordType, ResourceRecord};
use styx_resolution::{SelectionStrategy, UpstreamPool};

use crate::dnssec::material_cache::{DsOrigin, MaterialCache, SourcedMaterial};
use crate::dnssec::pushed::PushedReferrals;
use crate::dnssec::zone_flights::{Fetched, ZoneFlights};

/// Fetches chain material through the pool, preferring DS RRsets pushed by recursors.
///
/// Concurrent validations that need the same zone share one fetch, and what it ends with,
/// a failure included, is kept for the next ones.
pub struct PoolChainSource<S, U, C> {
    fetcher: Arc<Fetcher<S, U, C>>,
    flights: ZoneFlights,
}

struct Fetcher<S, U, C> {
    pool: Arc<UpstreamPool<S, U, C>>,
    pushed: Arc<PushedReferrals<C>>,
    cache: MaterialCache<C>,
    clock: Arc<C>,
    query_timeout: Duration,
    anchored: Vec<Name>,
    nsec3_cap: Nsec3IterationsCap,
}

impl<S, U, C> PoolChainSource<S, U, C>
where
    S: SelectionStrategy,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    /// A source asking `pool`, giving each query `query_timeout`. The zones `anchors` vouch
    /// for are apexes whose DNSKEY RRset the anchors authenticate directly.
    #[must_use]
    pub fn new(
        pool: Arc<UpstreamPool<S, U, C>>,
        pushed: Arc<PushedReferrals<C>>,
        clock: Arc<C>,
        query_timeout: Duration,
        anchors: &TrustAnchors,
        nsec3_cap: Nsec3IterationsCap,
    ) -> Self {
        Self {
            fetcher: Arc::new(Fetcher {
                pool,
                pushed,
                cache: MaterialCache::new(Arc::clone(&clock)),
                clock,
                query_timeout,
                anchored: anchors
                    .as_slice()
                    .iter()
                    .map(|anchor| anchor.owner().clone())
                    .collect(),
                nsec3_cap,
            }),
            flights: ZoneFlights::default(),
        }
    }

    /// Trusts the material of `zones` less, after a validation that used it ended Bogus: it
    /// expires soon, and a pushed DS is dropped. Returns whether one was, so that asking
    /// again may find other material.
    ///
    /// Material too short-lived to be held leaves no origin to look at, so a DS still pushed
    /// for such a zone is taken for the one it was built on.
    pub fn distrust(&self, zones: &[Name]) -> bool {
        let mut dropped = false;
        for zone in zones {
            if self.fetcher.cache.distrust(zone) != Some(DsOrigin::Pulled) {
                dropped |= self.fetcher.pushed.forget(zone);
            }
        }
        dropped
    }
}

impl<S, U, C> ChainSource for PoolChainSource<S, U, C>
where
    S: SelectionStrategy + 'static,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    async fn material_for(&self, zone: &Name) -> Result<ZoneCutMaterial, ChainSourceError> {
        if let Some(fetched) = self.fetcher.cache.get(zone) {
            return fetched;
        }
        let fetcher = Arc::clone(&self.fetcher);
        let wanted = zone.clone();
        self.flights
            .join_or_lead(zone, || async move { fetcher.fetch_once(&wanted).await })
            .await
    }
}

impl<S, U, C> Fetcher<S, U, C>
where
    S: SelectionStrategy,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    /// Fetches `zone`'s material and keeps the outcome, unless a fetch that ended between
    /// the caller's cache lookup and this task has just done so.
    async fn fetch_once(&self, zone: &Name) -> Fetched {
        if let Some(fetched) = self.cache.get(zone) {
            return fetched;
        }
        match self.fetch(zone).await {
            Ok(found) => {
                self.cache.keep(found.clone());
                Ok(found.material)
            }
            Err(error) => {
                self.cache.keep_failure(zone, error.clone());
                Err(error)
            }
        }
    }

    async fn fetch(&self, zone: &Name) -> Result<SourcedMaterial, ChainSourceError> {
        let sourced = |delegation, ds_origin| SourcedMaterial {
            material: ZoneCutMaterial::new(zone.clone(), delegation),
            ds_origin,
        };
        if self.anchored.contains(zone) {
            let dnskey = self.dnskey(zone).await?;
            return Ok(sourced(Delegation::Apex { dnskey }, DsOrigin::Pulled));
        }
        if let Some(delegation) = self.pushed_delegation(zone).await {
            return Ok(sourced(delegation, DsOrigin::Pushed));
        }
        Ok(sourced(
            self.pulled_delegation(zone).await?,
            DsOrigin::Pulled,
        ))
    }

    /// The secure delegation a pushed DS RRset makes with the zone's DNSKEY RRset.
    ///
    /// A pushed DS is not authenticated yet, and a forged one for an unsigned zone has no
    /// DNSKEY RRset to go with it: it is dropped, so that the pool's answer decides.
    async fn pushed_delegation(&self, zone: &Name) -> Option<Delegation> {
        let ds = self.pushed.ds_for(zone)?;
        match self.dnskey(zone).await {
            Ok(dnskey) => {
                tracing::debug!(%zone, origin = "pushed", "DS taken from a recursor referral");
                Some(Delegation::Signed { ds, dnskey })
            }
            Err(error) => {
                tracing::debug!(%zone, %error, "pushed DS dropped: no DNSKEY to match it");
                self.pushed.forget(zone);
                None
            }
        }
    }

    /// Asks for the DS RRset at `zone`: a signed one makes a secure delegation, and its
    /// absence is classified from the parent's denial records.
    ///
    /// The DNSKEY RRset is asked for at the same time, so a secure delegation costs one
    /// round trip. Its query is dropped as soon as the DS reply shows it is not needed.
    async fn pulled_delegation(&self, zone: &Name) -> Result<Delegation, ChainSourceError> {
        let mut asking_dnskey = pin!(self.ask(zone, RecordType::DNSKEY));
        let mut asking_ds = pin!(self.ask(zone, RecordType::DS));
        let mut early_dnskey = None;
        let reply = loop {
            tokio::select! {
                reply = &mut asking_ds => break reply?,
                reply = &mut asking_dnskey, if early_dnskey.is_none() => {
                    early_dnskey = Some(reply);
                }
            }
        };
        let ds = signed_rrset(&reply.answers, zone, RecordType::DS);
        if ds.records.is_empty() {
            return self.classify_absence(zone, &reply);
        }
        if ds.signatures.is_empty() {
            return Err(stripped(zone, RecordType::DS));
        }
        let dnskey_reply = match early_dnskey {
            Some(reply) => reply?,
            None => asking_dnskey.await?,
        };
        Ok(Delegation::Signed {
            ds,
            dnskey: signed_dnskey(zone, &dnskey_reply)?,
        })
    }

    /// No DS at `zone`: an unsigned delegation when the parent's signed NSEC or NSEC3
    /// records say so, otherwise not a zone cut at all. A reply without signed denial
    /// records proves neither, so it is an error rather than a guess.
    ///
    /// The classification only decides which material to hand over; the validator
    /// authenticates the proof against the parent's keys and checks it again.
    fn classify_absence(
        &self,
        zone: &Name,
        reply: &Message,
    ) -> Result<Delegation, ChainSourceError> {
        let proof_records: Vec<&ResourceRecord> = reply
            .authorities
            .iter()
            .filter(|record| matches!(record.rtype, RecordType::NSEC | RecordType::NSEC3))
            .collect();
        let signatures: Vec<ResourceRecord> = reply
            .authorities
            .iter()
            .filter(|record| covers_denial(record))
            .cloned()
            .collect();
        let mut signers: Vec<Name> = Vec::new();
        for record in &signatures {
            let RData::Rrsig(signature) = &record.rdata else {
                continue;
            };
            let signer = signature.signer_name();
            if !zone.is_subdomain_of(signer) {
                continue;
            }
            if !signers.iter().any(|seen| seen.eq_ignore_case(signer)) {
                signers.push(signer.clone());
            }
        }
        if signers.is_empty() || proof_records.is_empty() {
            return Err(stripped(zone, RecordType::NSEC));
        }
        let ds_denial = DenialProof::from_records(&proof_records)
            .map_err(|_| stripped(zone, RecordType::NSEC))?;
        if signers.iter().any(|signer| {
            ds_denial
                .prove_ds_absence(signer, zone, self.nsec3_cap)
                .is_ok()
        }) {
            return Ok(Delegation::Unsigned {
                ds_denial,
                signatures,
            });
        }
        Ok(Delegation::NotACut)
    }

    async fn dnskey(&self, zone: &Name) -> Result<SignedRrset, ChainSourceError> {
        signed_dnskey(zone, &self.ask(zone, RecordType::DNSKEY).await?)
    }

    async fn ask(&self, zone: &Name, rtype: RecordType) -> Result<Message, ChainSourceError> {
        let question = Question::new(zone.clone(), rtype, RecordClass::In);
        let now = self.clock.now_monotonic();
        let Some(deadline) = now.checked_add(self.query_timeout) else {
            return Err(ChainSourceError::Unavailable(zone.clone()));
        };
        match self.pool.resolve(&question, deadline).await {
            Ok(response) => Ok(response.message),
            Err(error) => {
                tracing::debug!(%zone, ?rtype, %error, "chain material query failed");
                Err(ChainSourceError::Unavailable(zone.clone()))
            }
        }
    }
}

fn signed_dnskey(zone: &Name, reply: &Message) -> Result<SignedRrset, ChainSourceError> {
    let dnskey = signed_rrset(&reply.answers, zone, RecordType::DNSKEY);
    if dnskey.records.is_empty() || dnskey.signatures.is_empty() {
        return Err(stripped(zone, RecordType::DNSKEY));
    }
    Ok(dnskey)
}

/// The records of `rtype` owned by `owner`, and the RRSIGs over them.
fn signed_rrset(records: &[ResourceRecord], owner: &Name, rtype: RecordType) -> SignedRrset {
    let owned = || {
        records
            .iter()
            .filter(|record| record.owner.eq_ignore_case(owner))
    };
    SignedRrset::new(
        owned()
            .filter(|record| record.rtype == rtype)
            .cloned()
            .collect(),
        owned()
            .filter(|record| {
                matches!(&record.rdata, RData::Rrsig(signature) if signature.type_covered() == rtype)
            })
            .cloned()
            .collect(),
    )
}

fn covers_denial(record: &ResourceRecord) -> bool {
    matches!(
        &record.rdata,
        RData::Rrsig(signature)
            if matches!(signature.type_covered(), RecordType::NSEC | RecordType::NSEC3)
    )
}

fn stripped(zone: &Name, rtype: RecordType) -> ChainSourceError {
    tracing::debug!(
        %zone,
        ?rtype,
        "upstream reply lacks the signed records DNSSEC requires; it may strip DNSSEC"
    );
    ChainSourceError::Unavailable(zone.clone())
}

#[cfg(test)]
#[path = "pull_tests.rs"]
mod tests;
