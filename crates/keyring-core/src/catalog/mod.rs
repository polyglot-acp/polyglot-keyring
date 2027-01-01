//! Local tool catalog indexing and on-demand ranked search (`external_mcp.search`).
//!
//! Pure, deterministic in-memory filtering and relevance ranking over cached
//! [`ToolDescriptor`](crate::protocol::ToolDescriptor) snapshots with zero network I/O and zero
//! secret exposure.

use std::collections::BTreeSet;

use crate::config::KeyringConfig;
use crate::protocol::{SearchToolsRequest, SearchToolsResponse, ToolDescriptor};
use crate::vault::CatalogCacheSnapshot;

/// Searches cached external MCP tools according to `req` filters, multi-term keyword relevance,
/// and [`KeyringConfig`] result limits.
///
/// Ranking tiers (when `req.query` contains non-whitespace terms):
/// 1. `tool.name` exact / prefix / token-segment / substring match
/// 2. `tool.connector_name` / `tool.connector_id` match
/// 3. `tool.description` match
///
/// Ties and empty-query searches sort deterministically by `(connector_id, name)`.
pub fn search_catalog(
    cache: &CatalogCacheSnapshot,
    connectors_needing_auth: Vec<String>,
    req: &SearchToolsRequest,
    config: &KeyringConfig,
) -> SearchToolsResponse {
    let connector_filter = req
        .connector_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let filtered_needing_auth: Vec<String> = connectors_needing_auth
        .into_iter()
        .filter(|id| match connector_filter {
            Some(filter) => id == filter,
            None => true,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let raw_query = req.query.as_deref().unwrap_or("").trim().to_lowercase();
    let tokens: Vec<&str> = raw_query.split_whitespace().collect();

    let candidate_iter: Box<dyn Iterator<Item = &ToolDescriptor> + '_> = match connector_filter {
        Some(connector_id) => match cache.tools_by_connector.get(connector_id) {
            Some(tools) => Box::new(tools.iter()),
            None => Box::new(std::iter::empty()),
        },
        None => Box::new(cache.tools_by_connector.values().flat_map(|v| v.iter())),
    };

    let mut ranked: Vec<(u32, &ToolDescriptor)> = Vec::new();
    for tool in candidate_iter {
        if req.read_only_only && tool.annotations.read_only_hint != Some(true) {
            continue;
        }

        if tokens.is_empty() {
            ranked.push((0, tool));
        } else if let Some(score) = score_tool(tool, &raw_query, &tokens) {
            ranked.push((score, tool));
        }
    }

    // Highest relevance score first; stable deterministic tie-break on (connector_id, name).
    ranked.sort_by(|(score_a, tool_a), (score_b, tool_b)| {
        score_b
            .cmp(score_a)
            .then_with(|| tool_a.connector_id.cmp(&tool_b.connector_id))
            .then_with(|| tool_a.name.cmp(&tool_b.name))
    });

    let total_matched = ranked.len();
    let max_limit = config.max_search_limit.max(1);
    let effective_limit = req
        .limit
        .unwrap_or(config.default_search_limit)
        .clamp(1, max_limit);

    let tools = ranked
        .into_iter()
        .take(effective_limit)
        .map(|(_, tool)| tool.clone())
        .collect();

    SearchToolsResponse {
        tools,
        total_matched,
        connectors_needing_auth: filtered_needing_auth,
    }
}

/// Computes a lightweight relevance score for `tool` against a lowercased query and its whitespace
/// tokens. Returns `None` if any query token fails to match all searchable fields (AND semantics).
fn score_tool(tool: &ToolDescriptor, full_query: &str, tokens: &[&str]) -> Option<u32> {
    let name = tool.name.to_lowercase();
    let connector_name = tool.connector_name.to_lowercase();
    let connector_id = tool.connector_id.to_lowercase();
    let description = tool.description.as_deref().unwrap_or("").to_lowercase();

    let name_segments: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();

    let mut score: u32 = 0;

    // Whole-query bonuses strictly prioritize exact and prefix tool-name matches.
    if name == full_query {
        score = score.saturating_add(1_000);
    } else if name.starts_with(full_query) {
        score = score.saturating_add(500);
    } else if name.contains(full_query) {
        score = score.saturating_add(250);
    }

    for &token in tokens {
        let mut token_best: u32 = 0;

        // Tier 1: Tool name matches (exact > prefix > segment > substring).
        if name == token {
            token_best = token_best.max(400);
        } else if name.starts_with(token) {
            token_best = token_best.max(240);
        } else if name_segments.contains(&token) {
            token_best = token_best.max(200);
        } else if name.contains(token) {
            token_best = token_best.max(140);
        }

        // Tier 2: Connector display name / identifier matches.
        if connector_name == token || connector_id == token {
            token_best = token_best.max(80);
        } else if connector_name.starts_with(token) || connector_id.starts_with(token) {
            token_best = token_best.max(60);
        } else if connector_name.contains(token) || connector_id.contains(token) {
            token_best = token_best.max(45);
        }

        // Tier 3: Description match.
        if description.contains(token) {
            token_best = token_best.max(15);
        }

        if token_best == 0 {
            return None;
        }
        score = score.saturating_add(token_best);
    }

    Some(score)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{CallerContext, ToolAnnotations};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_caller() -> CallerContext {
        CallerContext {
            node_id: "node-1".to_string(),
            session_id: "sess-1".to_string(),
            provider_id: None,
            bypass_permissions: false,
            approval_token: None,
        }
    }

    fn make_tool(
        connector_id: &str,
        connector_name: &str,
        name: &str,
        description: &str,
        read_only: Option<bool>,
    ) -> ToolDescriptor {
        ToolDescriptor {
            connector_id: connector_id.to_string(),
            connector_name: connector_name.to_string(),
            name: name.to_string(),
            description: Some(description.to_string()),
            input_schema: json!({ "type": "object" }),
            annotations: ToolAnnotations {
                read_only_hint: read_only,
                ..ToolAnnotations::default()
            },
        }
    }

    #[test]
    fn ranks_tool_name_above_connector_and_description() {
        let mut tools_by_connector = BTreeMap::new();
        tools_by_connector.insert(
            "conn-a".to_string(),
            vec![
                make_tool(
                    "conn-a",
                    "Issue Tracker",
                    "comment_add",
                    "Adds a comment to an issue",
                    Some(false),
                ),
                make_tool(
                    "conn-a",
                    "Workspace",
                    "issue",
                    "Generic item lookup",
                    Some(true),
                ),
                make_tool(
                    "conn-a",
                    "Workspace",
                    "issue_list",
                    "Lists all items",
                    Some(true),
                ),
                make_tool(
                    "conn-a",
                    "Workspace",
                    "list_issue_labels",
                    "Gets labels",
                    Some(true),
                ),
            ],
        );
        let cache = CatalogCacheSnapshot {
            schema_version: 1,
            tools_by_connector,
        };
        let req = SearchToolsRequest {
            caller: sample_caller(),
            query: Some("issue".to_string()),
            connector_id: None,
            read_only_only: false,
            limit: None,
        };

        let resp = search_catalog(&cache, vec![], &req, &KeyringConfig::default());
        let names: Vec<&str> = resp.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["issue", "issue_list", "list_issue_labels", "comment_add"]
        );
        assert_eq!(resp.total_matched, 4);
    }

    #[test]
    fn empty_query_sorts_deterministically_by_connector_and_name() {
        let mut tools_by_connector = BTreeMap::new();
        tools_by_connector.insert(
            "beta".to_string(),
            vec![
                make_tool("beta", "Beta", "z_tool", "desc", Some(true)),
                make_tool("beta", "Beta", "a_tool", "desc", Some(true)),
            ],
        );
        tools_by_connector.insert(
            "alpha".to_string(),
            vec![make_tool("alpha", "Alpha", "m_tool", "desc", Some(true))],
        );
        let cache = CatalogCacheSnapshot {
            schema_version: 1,
            tools_by_connector,
        };
        let req = SearchToolsRequest {
            caller: sample_caller(),
            query: Some("   ".to_string()),
            connector_id: None,
            read_only_only: false,
            limit: None,
        };

        let resp = search_catalog(&cache, vec![], &req, &KeyringConfig::default());
        let pairs: Vec<(&str, &str)> = resp
            .tools
            .iter()
            .map(|t| (t.connector_id.as_str(), t.name.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![("alpha", "m_tool"), ("beta", "a_tool"), ("beta", "z_tool")]
        );
    }
}
