//! The validator's chain source (Phase 06, 6d.2 and 6d.3): DS and DNSKEY RRsets asked of the
//! upstream pool on demand, the DS taken from a recursor's referral when one was pushed.
//!
//! A forwarder is asked with DO=1 and CD=1, and a recursor's descent sets DO=1, so either
//! returns the signed records. An answer that comes back without the
//! RRSIGs or denial records DNSSEC requires — a forwarder that strips them, an upstream that
//! ignores DO — is a [`ChainSourceError`], which the validator turns into
//! `Indeterminate/ChainMaterialUnavailable`. It is never taken for an unsigned zone: that
//! conflation is the downgrade this split exists to prevent.

use std::collections::HashSet;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use styx_core::{Clock, Upstream};
use styx_dnssec::{
    ChainSourceError, Delegation, DenialProof, Nsec3IterationsCap, SignedRrset, TrustAnchors,
    ZoneCutMaterial,
};
use styx_proto::{Message, Name, Question, RData, RecordClass, RecordType, ResourceRecord};
use styx_resolution::{SelectionStrategy, UpstreamPool};
use tracing::{Instrument, Span};

use crate::dnssec::material_cache::{
    AcceptedDs, DsOrigin, Fetched, MaterialCache, SourcedMaterial,
};
use crate::dnssec::material_size::within_limit;
use crate::dnssec::pushed::{PushedDs, PushedReferrals};
use crate::dnssec::signed_rrset::signed_rrset;
use crate::dnssec::zone_flights::ZoneFlights;

/// Fetches chain material through the pool, preferring DS RRsets pushed by recursors.
///
/// Concurrent validations that need the same zone and take DS RRsets of the same origins share
/// one fetch, and what it ends with, a failure included, is kept for the next ones.
pub struct PoolChainSource<S, U, C> {
    fetcher: Arc<Fetcher<S, U, C>>,
    flights: ZoneFlights<C>,
}

/// A zone whose material a validation used, and where the DS RRset in it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsultedZone {
    /// The zone.
    pub zone: Name,
    /// The origin of the material's DS RRset.
    pub ds_origin: DsOrigin,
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
    S: SelectionStrategy + 'static,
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
            flights: ZoneFlights::new(Arc::clone(&clock)),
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
        }
    }

    /// What the chain needs of `zone`: held already, or fetched now. Material built on a DS
    /// RRset not `accepted` is passed over, whether it is held or being fetched.
    pub async fn material(&self, zone: &Name, accepted: AcceptedDs) -> Fetched {
        if let Some(fetched) = self.fetcher.cache.get(zone, accepted) {
            return fetched;
        }
        let fetcher = Arc::clone(&self.fetcher);
        let wanted = zone.clone();
        self.flights
            .join_or_lead(zone, accepted, || {
                let span = tracing::debug_span!("chain_fetch", zone = %wanted);
                span.follows_from(Span::current());
                async move { fetcher.fetch_once(&wanted, accepted).await }.instrument(span)
            })
            .await
    }

    /// Trusts what a validation `consulted` less, after it ended Bogus: that material expires
    /// soon, and a pushed DS is dropped. Returns whether the validation used a pushed DS, so
    /// that asking again may find other material.
    ///
    /// Validations share material, so another may have dropped that DS already. This one was
    /// misled by it all the same.
    ///
    /// The pushed DS goes before the material built on it: the other way round, a fetch that
    /// starts in between would build that material again.
    pub fn distrust(&self, consulted: &[ConsultedZone]) -> bool {
        let mut used_pushed_ds = false;
        for ConsultedZone { zone, ds_origin } in consulted {
            let was_pushed = matches!(ds_origin, DsOrigin::Pushed { .. });
            used_pushed_ds |= was_pushed;
            if was_pushed && self.fetcher.pushed.forget(zone) {
                tracing::debug!(%zone, "pushed DS dropped: a validation that used it ended Bogus");
            }
            self.fetcher.cache.distrust(zone, *ds_origin);
        }
        used_pushed_ds
    }
}

impl<S, U, C> Fetcher<S, U, C>
where
    S: SelectionStrategy,
    U: Upstream + Clone + 'static,
    C: Clock,
{
    /// Fetches `zone`'s material and keeps the outcome, unless a fetch that ended between
    /// the caller's cache lookup and this task has just done so. Material whose pushed DS is no
    /// longer held serves only those who wait for it: a Bogus verdict may have dropped that DS,
    /// and a retry may have kept the pool's material since.
    async fn fetch_once(&self, zone: &Name, accepted: AcceptedDs) -> Fetched {
        if let Some(fetched) = self.cache.get(zone, accepted) {
            return fetched;
        }
        match self.fetch(zone, accepted).await {
            Ok(found) => {
                if self.holds_ds_of(&found) {
                    self.cache.keep(found.clone());
                }
                Ok(found)
            }
            Err(error) => {
                self.cache.keep_failure(zone, error.clone());
                Err(error)
            }
        }
    }

    /// Whether the DS RRset `found` is built on may still be used: the pool's always may.
    fn holds_ds_of(&self, found: &SourcedMaterial) -> bool {
        match (found.ds_origin, &found.material.delegation) {
            (DsOrigin::Pushed { .. }, Delegation::Signed { ds, .. }) => {
                self.pushed.holds(&found.material.zone, ds)
            }
            _ => true,
        }
    }

    async fn fetch(
        &self,
        zone: &Name,
        accepted: AcceptedDs,
    ) -> Result<SourcedMaterial, ChainSourceError> {
        if self.anchored.contains(zone) {
            let dnskey = self.dnskey(zone).await?;
            let apex = within_limit(zone, Delegation::Apex { dnskey })?;
            return Ok(SourcedMaterial::pulled(zone, apex));
        }
        if accepted == AcceptedDs::PushedOrPulled {
            if let Some(pushed) = self.pushed_material(zone).await? {
                return Ok(pushed);
            }
        }
        let delegation = within_limit(zone, self.pulled_delegation(zone).await?)?;
        Ok(SourcedMaterial::pulled(zone, delegation))
    }

    /// The secure delegation a pushed DS RRset, if there is one, makes with the zone's
    /// DNSKEY RRset.
    ///
    /// A pushed DS is not authenticated yet, and a forged one for an unsigned zone has no
    /// DNSKEY RRset to go with it, or none that fits beside it: it is dropped, so that the
    /// pool's answer decides. A DNSKEY query that got no usable reply (none at all, or only a
    /// SERVFAIL, REFUSED or malformed one) says nothing about the DS, and asking the same
    /// upstreams for more would only wait for them twice: it is an error.
    async fn pushed_material(
        &self,
        zone: &Name,
    ) -> Result<Option<SourcedMaterial>, ChainSourceError> {
        let Some(PushedDs {
            rrset: ds,
            expires_at,
        }) = self.pushed.ds_for(zone)
        else {
            return Ok(None);
        };
        let reply = self.ask(zone, RecordType::DNSKEY).await?;
        let delegation = signed_dnskey(zone, &reply)
            .and_then(|dnskey| within_limit(zone, Delegation::Signed { ds, dnskey }));
        match delegation {
            Ok(delegation) => {
                tracing::debug!(%zone, origin = "pushed", "DS taken from a recursor referral");
                Ok(Some(SourcedMaterial {
                    material: ZoneCutMaterial::new(zone.clone(), delegation),
                    ds_origin: DsOrigin::Pushed { expires_at },
                }))
            }
            Err(error) => {
                tracing::debug!(%zone, %error, "pushed DS dropped: no usable DNSKEY");
                self.pushed.forget(zone);
                Ok(None)
            }
        }
    }

    /// Asks for the DS RRset at `zone`: a signed one makes a secure delegation, and its
    /// absence is classified from the parent's denial records.
    ///
    /// The DNSKEY RRset is asked for at the same time, so a secure delegation costs one
    /// round trip. The price is one query whose reply nobody reads for every unsigned
    /// delegation and every name that is not a cut: once the DS reply shows that the keys are
    /// not needed nothing waits for them, but by then the query has been sent.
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
        let signatures: Vec<ResourceRecord> = reply
            .authorities
            .iter()
            .filter(|record| covers_denial(record))
            .cloned()
            .collect();
        let signers = denial_signers(&signatures, zone);
        if signers.is_empty() {
            return Err(stripped(zone, RecordType::NSEC));
        }
        let authorities: Vec<&ResourceRecord> = reply.authorities.iter().collect();
        let ds_denial = DenialProof::from_records(&authorities).map_err(|error| {
            tracing::debug!(%zone, %error, "the signed records make no usable DS denial");
            ChainSourceError::Unavailable(zone.clone())
        })?;
        if signers
            .iter()
            .any(|signer| self.denies_ds(&ds_denial, signer, zone))
        {
            return Ok(Delegation::Unsigned {
                ds_denial,
                signatures,
            });
        }
        Ok(Delegation::NotACut)
    }

    /// Whether `denial`, taken as records of the zone `signer`, shows an unsigned delegation
    /// at `zone`.
    fn denies_ds(&self, denial: &DenialProof, signer: &Name, zone: &Name) -> bool {
        match denial.prove_ds_absence(signer, zone, self.nsec3_cap) {
            Ok(_) => true,
            Err(error) => {
                tracing::debug!(%zone, %signer, %error, "no unsigned delegation proven");
                false
            }
        }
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

/// Every distinct signer of `signatures` that is `zone` or above it, the only ones that can
/// deny a DS there.
fn denial_signers<'a>(signatures: &'a [ResourceRecord], zone: &Name) -> HashSet<&'a Name> {
    signatures
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Rrsig(signature) => Some(signature.signer_name()),
            _ => None,
        })
        .filter(|signer| zone.is_subdomain_of(signer))
        .collect()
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
