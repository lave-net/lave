//! Strictly bounded repair for a single unexpected pre-reply SS EOF.
//! Delegates shared bounded handshake capture and repair to `lave_runtime`.
pub(super) use lave_runtime::tunnel_router::{
    SS_HELLO_REPLY_TIMEOUT as REPLY, SsHelloHandshake as Handshake,
    record_ss_hello_replied as replied,
};

pub(crate) fn snapshot() -> serde_json::Value {
    lave_runtime::tunnel_router::ss_hello_recovery_snapshot()
}

#[cfg(test)]
mod tests;
