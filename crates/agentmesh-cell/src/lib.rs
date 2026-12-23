//! Isolated autonomous ConversationCell supervisor (T-11) and optional container sandbox (T-14).

#[cfg(feature = "container")]
pub mod container_sandbox;
pub mod logical_sandbox;
pub mod supervisor;

pub use logical_sandbox::LogicalCellSandbox;
pub use supervisor::CellSupervisor;
