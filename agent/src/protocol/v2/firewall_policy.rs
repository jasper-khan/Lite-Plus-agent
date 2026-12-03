use super::firewall::FirewallIntent;

/// Copies a one-sided ping/deny switch onto both stacks.
/// Plus UI is one switch; a later v4/v6 NIC must inherit the same policy.
pub fn unify_paired_policy(intent: &mut FirewallIntent) {
    if intent.default_deny4 || intent.default_deny6 {
        intent.default_deny4 = true;
        intent.default_deny6 = true;
    }
    if intent.block_ping4 || intent.block_ping6 {
        intent.block_ping4 = true;
        intent.block_ping6 = true;
    }
}
