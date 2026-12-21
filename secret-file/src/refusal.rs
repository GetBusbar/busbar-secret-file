// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Internal refusal error types mapped to SDK [`Fail`] at the plugin boundary.

use busbar_plugin_sdk::fail::{failed, refused, Fail};

/// Classification of secret read failures mapped to SDK [`Fail`] codes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SecretErrorKind {
    NotFound,
    Denied,
    Invalid,
    Unavailable,
}

/// Failure kind and path-scoped diagnostic message (never includes secret content).
#[derive(Debug)]
pub(crate) struct SecretModuleError {
    pub(crate) kind: SecretErrorKind,
    pub(crate) message: String,
}

impl SecretModuleError {
    pub(crate) fn new(kind: SecretErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(SecretErrorKind::Invalid, message)
    }
}

pub(crate) type SecretResult<T> = Result<T, SecretModuleError>;

impl From<SecretModuleError> for Fail {
    fn from(e: SecretModuleError) -> Fail {
        match e.kind {
            SecretErrorKind::NotFound => Fail::refused_because(refused::R_NOT_FOUND, e.message),
            SecretErrorKind::Denied => Fail::refused_because(refused::R_DENIED, e.message),
            SecretErrorKind::Invalid => Fail::refused_because(refused::R_INVALID, e.message),
            SecretErrorKind::Unavailable => Fail::failed_because(failed::F_UNAVAILABLE, e.message),
        }
    }
}
