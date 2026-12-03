//! MCP server and tool inventory: changes worth flagging (V1 A7).
//!
//! A tool whose description changes after it was first used is the classic
//! "rug pull" (tool poisoning): the agent trusts a tool, then its
//! instructions change. A server whose version changes is a supply-chain
//! event worth noticing.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryChange {
    /// A server reported a different version than before.
    ServerVersion,
    /// A tool's description differs from the one first recorded.
    ToolDescription,
}

impl InventoryChange {
    pub fn as_str(self) -> &'static str {
        match self {
            InventoryChange::ServerVersion => "server_version",
            InventoryChange::ToolDescription => "tool_description",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "server_version" => Some(Self::ServerVersion),
            "tool_description" => Some(Self::ToolDescription),
            _ => None,
        }
    }
}

/// The MCP server of a tool name (`mcp__server__tool` → `server`).
pub fn mcp_server(tool_name: &str) -> Option<(&str, &str)> {
    let rest = tool_name.strip_prefix("mcp__")?;
    let (server, tool) = rest.split_once("__")?;
    (!server.is_empty() && !tool.is_empty()).then_some((server, tool))
}

/// Normalized description for comparison (whitespace collapsed).
pub fn normalize(description: &str) -> String {
    description.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mcp_names_and_normalizes() {
        assert_eq!(
            mcp_server("mcp__github__create_issue"),
            Some(("github", "create_issue"))
        );
        assert_eq!(mcp_server("Bash"), None);
        assert_eq!(mcp_server("mcp__x"), None);
        assert_eq!(normalize(" a\n  b "), "a b");
        for c in [
            InventoryChange::ServerVersion,
            InventoryChange::ToolDescription,
        ] {
            assert_eq!(InventoryChange::parse(c.as_str()), Some(c));
        }
    }
}
