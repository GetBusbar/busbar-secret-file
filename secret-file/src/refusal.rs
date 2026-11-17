// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The refusal a read gives and the wiped value it returns, in this plugin's own terms; each maps to
//! one SDK [`Fail`] and one [`Reply`](busbar_plugin_abi::records::Reply) record at the edge (`door`).

use busbar_plugin_abi::fail::{failed, refused, Fail};

/// What a read refused as. The code core sees is [`Fail`]'s; core alone decides whether to retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretErrorKind {
    /// The file does not exist: REFUSED R_NOT_FOUND.
    NotFound,
    /// The OS refused this process the file: REFUSED R_DENIED.
    Denied,
    /// The reference or the path names something a secret cannot be (a directory, an empty file, a
    /// file over the bound, a malformed reference): REFUSED R_INVALID.
    Invalid,
    /// A transient I/O failure: FAILED F_UNAVAILABLE.
    Unavailable,
}

/// A refusal: its kind and a text naming the path, never the content.
#[derive(Debug, Clone, PartialEq, Eq)]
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
