use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustSpec {
    pub from: Vec<String>,
    pub header: String,
}
