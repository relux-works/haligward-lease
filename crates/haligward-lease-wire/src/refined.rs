//! Validated inputs for commands and configuration. Reporting DTOs retain their wire shape.
use haligward_lease_core::CoreError;
use serde::{Deserialize, Serialize};

use crate::{
    core_error_code, valid_lease_id, valid_request_id, valid_requester_id, valid_short_id,
    valid_tag_or_resource_id, valid_webhook_url, validate_scope, validate_subject_pattern,
};

fn parse_owned(
    value: String,
    validate: fn(&str) -> bool,
    err: CoreError,
) -> Result<String, &'static str> {
    if validate(&value) {
        Ok(value)
    } else {
        Err(core_error_code(err))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Tag(String);
impl Tag {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for Tag {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for Tag {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_tag_or_resource_id, CoreError::InvalidTag).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ResourceId(String);
impl ResourceId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for ResourceId {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for ResourceId {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(
            value,
            valid_tag_or_resource_id,
            CoreError::InvalidResourceId,
        )
        .map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct LeaseId(String);
impl LeaseId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for LeaseId {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for LeaseId {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_lease_id, CoreError::InvalidLeaseId).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RequestId(String);
impl RequestId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for RequestId {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for RequestId {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_request_id, CoreError::InvalidRequestId).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RequesterId(String);
impl RequesterId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for RequesterId {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for RequesterId {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_requester_id, CoreError::InvalidRequesterId).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct WebhookUrl(String);
impl WebhookUrl {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for WebhookUrl {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for WebhookUrl {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_webhook_url, CoreError::InvalidRequest).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct HookName(String);
impl HookName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for HookName {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for HookName {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_short_id, CoreError::InvalidRequest).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ShortId(String);
impl ShortId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for ShortId {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for ShortId {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, valid_short_id, CoreError::InvalidRequest).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ScopePattern(String);
impl ScopePattern {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for ScopePattern {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for ScopePattern {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, validate_scope, CoreError::InvalidRequest).map(Self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct SubjectPattern(String);
impl SubjectPattern {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<&str> for SubjectPattern {
    type Error = &'static str;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from(value.to_owned())
    }
}
impl TryFrom<String> for SubjectPattern {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        parse_owned(value, validate_subject_pattern, CoreError::InvalidRequest).map(Self)
    }
}
