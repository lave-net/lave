//! Preserve the configured order without spending a full I/O timeout at
//! each encrypted pool before the packet client can receive an answer.
use super::{
    Arc, AtomicBool, DnsAnswer, DnsRequest, DnsResolver, Duration, NEGATIVE_GRACE_A,
    NEGATIVE_GRACE_AAAA, Ordering, RuntimeDns, RuntimeError, timeout,
};

pub(super) const PREFERENCE: Duration = Duration::from_millis(650);
type Answer = Result<DnsAnswer, RuntimeError>;

// A configured answer can win at either stage. If both stages fail,
// retain a refusal so system_after_error cannot reinterpret it as an outage.
fn after_failure(error: RuntimeError, other: Answer) -> Answer {
    if other.is_err() && matches!(error, RuntimeError::Rejected | RuntimeError::SilentDrop) {
        Err(error)
    } else {
        other
    }
}

// A negative is already a usable answer while sibling resolvers still
// have their short grace period. Never interpret that grace as a stall.
pub(super) struct Preference {
    overlap: bool,
    negative: AtomicBool,
}

impl Preference {
    pub(super) fn received_negative(&self) {
        self.negative.store(true, Ordering::Release);
    }
}

impl RuntimeDns {
    pub(super) async fn direct_answer(
        self: &Arc<Self>,
        req: &DnsRequest,
        servers: &[DnsResolver],
        generation: u64,
        sender: &super::AnswerSender,
    ) -> Answer {
        let prefer_pinned = self.prefer_domestic_dot_for_direct.load(Ordering::Acquire)
            && !self.domestic_dot.is_empty();
        let has_backup =
            !self.direct.is_empty() && !self.normal.is_empty() && servers != self.normal.as_slice();
        let public_name = (prefer_pinned || has_backup)
            && !crate::tunnel_router::is_local_lan_domain(&req.name)
            && !self.has_loopback_resolver();
        let overlap = public_name
            && self.policy_resolvers(&req.name).is_none()
            && servers
                .iter()
                .chain(&self.normal)
                .all(|s| matches!(s, DnsResolver::Tls { .. } | DnsResolver::Https { .. }));

        let preference = Preference {
            overlap,
            negative: AtomicBool::new(false),
        };

        // Keep OS fallback outside both races. Only the last distinct pool
        // owns recovery, even when the earlier candidates are still live.
        let query = async |pool: &[DnsResolver], stage: Option<&Preference>| {
            let stage = match stage {
                Some(p) => super::peers::Stage::Preferred(p),
                None if preference.overlap => super::peers::Stage::FinalDirect(sender),
                None => super::peers::Stage::Ordinary,
            };
            let wire = self.ask_pool_inner(req, pool, false, stage).await?;
            Self::parse_answer(req, &wire)
        };
        let configured = || async {
            if has_backup {
                self.prefer(
                    req,
                    generation,
                    &preference,
                    || query(servers, Some(&preference)),
                    || query(&self.normal, None),
                )
                .await
            } else {
                query(servers, None).await
            }
        };
        let result = if prefer_pinned && public_name {
            self.prefer(
                req,
                generation,
                &preference,
                || self.query_domestic_request_inner(req, false),
                configured,
            )
            .await
        } else {
            configured().await
        };
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(RuntimeError::Timeout);
        }
        match result {
            Err(e) => {
                let last = if has_backup { &self.normal } else { servers };
                self.system_after_error(req, last, false, e).await
            }
            _ => result,
        }
    }

    async fn prefer<P: Future<Output = Answer>, F: Future<Output = Answer>>(
        &self,
        req: &DnsRequest,
        generation: u64,
        preference: &Preference,
        first: impl FnOnce() -> P,
        next: impl FnOnce() -> F,
    ) -> Answer {
        let mut first = std::pin::pin!(first());
        let early = if preference.overlap {
            timeout(PREFERENCE, &mut first).await.ok()
        } else {
            Some((&mut first).await)
        };
        if let Some(Ok(answer)) = early {
            return Ok(answer);
        }
        if self.generation.load(Ordering::Acquire) != generation {
            return Err(RuntimeError::Timeout);
        }
        if early.is_none() && preference.negative.load(Ordering::Acquire) {
            return first.await;
        }
        // Materialize the fallback only after the preferred stage stalls or fails.
        let mut next = Box::pin(next());
        if let Some(Err(err)) = early {
            return after_failure(err, next.await);
        }

        tokio::select! {
            biased;
            answer = &mut first => match answer {
                Ok(_) => answer,
                Err(err) => after_failure(err, next.await),
            },
            answer = &mut next => match answer {
                Err(err) => after_failure(err, first.await),
                Ok(negative) if negative.addresses.is_empty() => {
                    let grace = if req.qtype == 28 { NEGATIVE_GRACE_AAAA } else { NEGATIVE_GRACE_A };
                    match timeout(grace, first).await {
                        Ok(Ok(preferred)) => Ok(preferred),
                        _ => Ok(negative),
                    }
                }
                Ok(_) => answer,
            }
        }
    }
}
