use thiserror::Error;

#[derive(Error, Debug)]
pub enum AetherError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("quic: {0}")]
    Quic(#[from] quiche::Error),

    #[error("h3: {0}")]
    H3(#[from] quiche::h3::Error),

    #[error("tls: {0}")]
    Tls(String),

    #[error("ech: {0}")]
    Ech(String),

    #[error("masque: {0}")]
    Masque(String),

    #[error("masque: h2 connect-ip status {0}")]
    H2ConnectRejected(u16),

    #[error("prober: no clean endpoint found")]
    NoCleanEndpoint,

    #[error("selecting the next verified MASQUE route")]
    NextMasqueRoute,

    #[error("capsule: {0}")]
    Capsule(String),

    #[error("api: {0}")]
    Api(String),

    #[error("identity refused: {0}")]
    IdentityRefused(String),

    #[error("cancelled")]
    Cancelled,

    #[error("another flow to the same server was faster")]
    SlowerFlow,

    #[error("direct_route/{code}: {detail}")]
    DirectRoute { code: &'static str, detail: String },

    #[error("other: {0}")]
    Other(String),
}

impl AetherError {
    pub fn short_reason(&self) -> &'static str {
        if matches!(self, Self::H2ConnectRejected(_)) {
            return "rejected";
        }
        let text = self.to_string().to_ascii_lowercase();
        if text.contains("status 4") || text.contains("status 5") {
            "rejected"
        } else if text.contains("round trips") || text.contains("no traffic") || text.contains("data-plane") {
            "no_data"
        } else if text.contains("timed out") || text.contains("timeout") {
            "timeout"
        } else if text.contains("tls") || text.contains("certificate") {
            "tls"
        } else if text.contains("unreachable") {
            "unreachable"
        } else {
            "closed"
        }
    }
}

pub type Result<T> = std::result::Result<T, AetherError>;
