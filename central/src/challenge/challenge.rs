use serde::{Deserialize, Serialize};
use shared::resource::ResourceType;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeType {
    /// Post a comment on the level
    #[default]
    Comment,
    /// Set a value in the custom field in the profile
    ProfileField,
    /// Like ProfileField but for /v1/ users, never to be used directly
    LegacyProfileField,
}

impl From<ResourceType> for ChallengeType {
    fn from(value: ResourceType) -> Self {
        match value {
            ResourceType::Level => ChallengeType::Comment,
            ResourceType::ProfileField => ChallengeType::ProfileField,
            ResourceType::LegacyProfileField => ChallengeType::LegacyProfileField,
        }
    }
}

impl From<ChallengeType> for ResourceType {
    fn from(value: ChallengeType) -> ResourceType {
        match value {
            ChallengeType::Comment => ResourceType::Level,
            ChallengeType::ProfileField => ResourceType::ProfileField,
            ChallengeType::LegacyProfileField => ResourceType::LegacyProfileField,
        }
    }
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ChallengeData {
    pub r#type: ChallengeType,
    /// ID of the target bot account / uploaded level for submitting challenge result
    pub resource_id: i32,
    pub challenge_id: u32,
    #[serde(rename = "secret")]
    pub challenge_value: u32,
    #[serde(rename = "s_secret")]
    pub secret: u64,
}

#[derive(Serialize)]
pub struct CompletedChallengeData {}

// random fun math
fn solve_challenge(value: u32) -> u32 {
    let mut value = value as u64;
    value = value.wrapping_mul(0x9e3779b97f4a7c15);
    value ^= value >> 27;
    value = value.wrapping_mul(0x9e3779b1);
    value ^= value >> 31;
    value as u32
}

fn solve_challenge_legacy(value: i32) -> i32 {
    value ^ 0x5F3759DF
}

/// Returns a pair (value, answer) for an auth challenge
pub fn compute_challenge_pair() -> (u32, u32) {
    let value = rand::random();
    let answer = solve_challenge(value);
    (value, answer)
}

pub fn compute_challenge_pair_legacy() -> (u32, u32) {
    let value: i32 = rand::random();
    let answer = solve_challenge_legacy(value);
    (value as u32, answer as u32)
}
