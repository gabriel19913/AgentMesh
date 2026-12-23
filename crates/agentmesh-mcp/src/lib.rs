//! Dual-mode MCP JSON-RPC 2.0 server (`stdio` proxy & `HTTP/SSE`) exposing the 6 AgentMesh tools (FR-10).

pub mod server;

pub use server::{JsonRpcRequest, JsonRpcResponse, McpBackend, McpServer};
