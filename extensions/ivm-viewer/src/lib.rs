// SPDX-License-Identifier: Apache-2.0
//! A calm, read-only view of `ivm` execution ledgers for the people who decide.
#![forbid(unsafe_code)]

pub mod api;
mod budget;
pub mod html;
pub mod integrity;
pub mod judge;
pub mod ledger;
pub mod map;
pub mod model;
pub mod page;
pub mod protocol;
pub mod query;
pub mod replay;
pub mod serve;
pub mod store;
pub mod wire;
