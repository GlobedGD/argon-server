use std::{
    net::IpAddr,
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    challenge::{ChallengeError, ChallengeType, compute_challenge_pair, compute_challenge_pair_legacy},
    config::AppConfig,
    node_manager::{NodeManager, node::ArgonNode},
    util::{RateLimitOutcome, RateLimiter},
};

use super::ChallengeData;
use dashmap::DashMap;
use parking_lot::Mutex;
use shared::{
    message::{GDAccountData, UserChallengeOutcome},
    resource::ResourceKey,
};
use tracing::{error, info, warn};

const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(30);
const CHALLENGE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_PENDING_CHALLENGES: usize = 2048;

struct PendingChallenge {
    answer: u32,
    secret: Option<u64>,
    id: u32,
    account_id: i32,
    started_at: Instant,
    node: Arc<ArgonNode>,
    still_pending: AtomicBool,
    polled: AtomicBool,
    result: Mutex<Option<Result<GDAccountData, ChallengeError>>>,
}

impl PendingChallenge {
    // Run once the challenge is completed or timed out, will tell the node to clean up the state
    pub fn deregister(&self) {
        if self.still_pending.swap(false, Ordering::Relaxed) {
            self.node.queue_cleanup(self.id);
        }
    }

    pub fn no_deregister(&self) {
        self.still_pending.store(false, Ordering::Relaxed);
    }

    pub fn get_result(&self) -> Result<Option<GDAccountData>, ChallengeError> {
        self.result.lock().take().transpose()
    }

    pub fn on_poll(&self) {
        if !self.polled.swap(true, Ordering::Relaxed) {
            // once the user polls the challenge endpoint, we know they submitted the result to GD api,
            // and this means we can tell the node handling this request to start actively expecting the result.
            self.node.queue_should_poll(self.id);
        }
    }
}

impl Drop for PendingChallenge {
    fn drop(&mut self) {
        self.deregister();
    }
}

pub struct ChallengeController {
    pending_challenges: DashMap<u32, PendingChallenge>,
    node_manager: Arc<NodeManager>,
    legacy_ident: Option<String>,

    rate_limiter: RateLimiter<IpAddr>,
}

impl ChallengeController {
    pub fn new(config: &AppConfig, node_manager: Arc<NodeManager>) -> Self {
        let legacy_ident = if config.legacy.enabled {
            if config.legacy.ident.is_none() {
                error!("legacy API is enabled but the ident is not set, see README");
                std::process::exit(1);
            }

            Some(config.legacy.ident.clone().unwrap())
        } else {
            None
        };

        let mut rate_limiter = RateLimiter::new(Duration::from_mins(15), 16384);
        rate_limiter.set_replenish_1_per(Duration::from_secs(15));
        rate_limiter.set_max_burst(NonZeroU32::new(2).unwrap());

        Self {
            pending_challenges: DashMap::new(),
            node_manager,
            legacy_ident,
            rate_limiter,
        }
    }

    pub fn run_cleanup(&self) {
        let now = Instant::now();
        let cutoff = now - CHALLENGE_CLEANUP_TIMEOUT;

        self.pending_challenges.retain(|_, c| c.started_at > cutoff);
    }

    pub fn node_manager(&self) -> &Arc<NodeManager> {
        &self.node_manager
    }

    pub fn get_legacy_ident(&self) -> Option<&str> {
        self.legacy_ident.as_deref()
    }

    pub fn start_challenge(
        &self,
        account_id: i32,
        challenge_type: ChallengeType,
        ip_addr: IpAddr,
        use_secret: bool,
    ) -> Result<ChallengeData, ChallengeError> {
        if self.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            return Err(ChallengeError::TooManyChallengesInProgress);
        }

        if !self.node_manager.any_nodes_up() {
            return Err(ChallengeError::NoAvailableResource);
        }

        let is_legacy = challenge_type == ChallengeType::LegacyProfileField;
        let (resource_key, node) = self.find_resource_for_challenge(challenge_type)?;

        // check rate limiter now, after we are certain there's a resource
        match self.rate_limiter.check(ip_addr) {
            RateLimitOutcome::Allowed => {}
            RateLimitOutcome::RateLimited { .. } => return Err(ChallengeError::RateLimited),
        }

        let (value, answer) = if is_legacy {
            compute_challenge_pair_legacy()
        } else {
            compute_challenge_pair()
        };
        let challenge_id = rand::random();
        let secret = if use_secret { Some(rand::random()) } else { None };

        // tell the node to start watching for the challenge result
        node.queue_challenge(resource_key, account_id, challenge_id);

        self.pending_challenges.insert(
            challenge_id,
            PendingChallenge {
                id: challenge_id,
                answer,
                secret,
                account_id,
                started_at: Instant::now(),
                node,
                polled: AtomicBool::new(false),
                still_pending: AtomicBool::new(true),
                result: Mutex::new(None),
            },
        );

        Ok(ChallengeData {
            r#type: resource_key.r#type.into(),
            resource_id: resource_key.id,
            challenge_id,
            challenge_value: value,
            secret: secret.unwrap_or(0),
        })
    }

    pub fn start_legacy_challenge(
        &self,
        account_id: i32,
        ip_addr: IpAddr,
    ) -> Result<ChallengeData, ChallengeError> {
        self.start_challenge(account_id, ChallengeType::LegacyProfileField, ip_addr, false)
    }

    pub fn poll_challenge(
        &self,
        challenge_id: u32,
        account_id: i32,
        answer: u32,
        secret: Option<u64>,
    ) -> Result<Option<GDAccountData>, ChallengeError> {
        let node = match self.pending_challenges.get(&challenge_id) {
            None => return Err(ChallengeError::ChallengeNotFound),
            Some(c) => {
                // verify that we aren't passing bogus data
                if c.answer != answer || c.account_id != account_id || c.secret != secret {
                    return Err(ChallengeError::IncorrectAnswer);
                }

                c.node.clone()
            }
        };

        // drive progres on all messages, unconditionally
        self.process_pending_results_from_node(&node);

        // and check again
        let result = {
            let challenge =
                self.pending_challenges.get(&challenge_id).ok_or(ChallengeError::ChallengeNotFound)?;

            challenge.on_poll();

            if challenge.started_at.elapsed() > CHALLENGE_TIMEOUT {
                Err(ChallengeError::TimedOut)
            } else {
                challenge.get_result()
            }
        };

        // remove challenge only if the result is not Ok(None), aka pending
        let terminal = matches!(result, Ok(Some(_)) | Err(_));
        if terminal && let Some((_, c)) = self.pending_challenges.remove(&challenge_id) {
            info!(
                "challenge for account {} completed after {:?}, result: {:?}",
                account_id,
                c.started_at.elapsed(),
                result
            );
        }

        result
    }

    fn process_pending_results_from_node(&self, node: &ArgonNode) {
        for result in node.get_pending_results() {
            let Some(c) = self.pending_challenges.get(&result.challenge_id) else {
                warn!("worker sent unknown challenge ID: {}", result.challenge_id);
                continue;
            };

            *c.result.lock() = Some(if result.outcome == UserChallengeOutcome::Success {
                let Some(data) = result.account_data else {
                    warn!("worker sent no account data for completed challenge ID: {}", result.challenge_id);
                    continue;
                };

                if data.account_id != c.account_id {
                    warn!(
                        "wrong account ID in challenge result: {} (expected {})",
                        data.account_id, c.account_id
                    );
                    continue;
                }

                if result.answer == c.answer {
                    Ok(data)
                } else {
                    Err(ChallengeError::IncorrectAnswer)
                }
            } else {
                Err(result.outcome.into())
            });

            // because we received a reply for this auth challenge from the node, the node automatically deregisters the challenge
            c.no_deregister();
        }
    }

    fn find_resource_for_challenge(
        &self,
        challenge_type: ChallengeType,
    ) -> Result<(ResourceKey, Arc<ArgonNode>), ChallengeError> {
        self.node_manager
            .find_resource_for_challenge(challenge_type.into())
            .ok_or(ChallengeError::NoAvailableResource)
    }

    pub fn pick_supported_challenge_type(
        &self,
        client_supported: &[ChallengeType],
    ) -> Result<ChallengeType, ChallengeError> {
        // challenge types sorted in order of preference
        const ALL_CHALLENGES: &[ChallengeType] = &[ChallengeType::Comment, ChallengeType::ProfileField];

        if !self.node_manager.any_nodes_up() {
            return Err(ChallengeError::NoAvailableResource);
        }

        for &c in ALL_CHALLENGES {
            if !client_supported.contains(&c) {
                continue;
            }

            if self.node_manager.supports_resource_type(c.into()) {
                return Ok(c);
            }
        }

        Err(ChallengeError::ChallengeTypeNotSupported)
    }
}
