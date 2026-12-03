pub mod firewall;
pub mod firewall_policy;
pub mod jsonrpc;
pub mod protection;

pub use firewall::*;
pub use firewall_policy::*;
pub use jsonrpc::*;
pub use protection::*;

/// Deserializes JSON `null` as `T::default()` so Go `nil` slices/maps encoded as `null`
/// on the wire match Go `encoding/json` behavior.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(<Option<T> as serde::Deserialize>::deserialize(deserializer)?.unwrap_or_default())
}
