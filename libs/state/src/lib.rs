// Copyright (c) 2024 Ronan LE MEILLAT for SCTG Development
//
// This file is part of the SCTGDesk project.
//
// SCTGDesk is free software: you can redistribute it and/or modify
// it under the terms of the Affero General Public License version 3 as
// published by the Free Software Foundation.
//
// SCTGDesk is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// Affero General Public License for more details.
//
// You should have received a copy of the Affero General Public License
// along with SCTGDesk. If not, see <https://www.gnu.org/licenses/agpl-3.0.html>.
mod database;
mod state;
mod bearer;
pub mod retry;
pub mod device_owner;
pub mod device_call;
pub mod admission;
pub mod audit_export;

#[cfg(any(test, feature = "test-util"))]
pub mod testing;

pub use utils::{UserId, SessionId};

pub use state::{ApiState, AuditPurger, AuditNoteError, OIDC_LOGIN_TTL_SECS, OIDC_RESULT_TTL_SECS};
pub use audit_export::{AuditExportStore, StartChange, StartError};
pub use database::export::{ExportLock, ExportRow, APPLICATION_NAME};
pub use bearer::{AuthenticatedUser, AuthenticatedAdmin};

pub mod types;

/// `OAUTH2_CREATE_USER=1`: users created at their first OIDC login are active.
pub fn oauth2_create_user() -> bool {
    std::env::var("OAUTH2_CREATE_USER").unwrap_or_default() == "1"
}
