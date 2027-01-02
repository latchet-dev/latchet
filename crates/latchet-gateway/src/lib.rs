//! The MCU gateway: a Latchet node that stands in for microcontrollers.
//!
//! The contract is `docs/spec/mcu-gateway.md`.

#![forbid(unsafe_code)]

pub mod cert;
pub mod code;
pub mod gateway;
pub mod lan;
pub mod limits;
pub mod listen;
pub mod local;
pub mod outbound;
pub mod request;
pub mod store;
pub mod sys;
pub mod tls;

mod claims;
mod guard;
mod relay;
