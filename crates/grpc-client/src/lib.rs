mod buffer;
mod client;
#[cfg(test)]
mod proto_tests;
mod retry;
mod types;

pub mod pb {
    tonic::include_proto!("eguard.v1");
}

pub use buffer::{
    estimate_event_size, EventBuffer, OfflineBuffer, SqliteBuffer, DEFAULT_BUFFER_CAP_BYTES,
};
pub use client::Client;
pub use retry::RetryPolicy;
pub use types::{
    ArtifactUploadEnvelope, ArtifactUploadResult, BaselineProfileEnvelope, BookmarkCredential,
    CampaignAlert, CampaignAlertResponse, CertificatePolicyEnvelope, CommandEnvelope,
    ComplianceCheckEnvelope, ComplianceEnvelope, DlpStatusEnvelope, EnrollmentEnvelope,
    EnrollmentResultEnvelope, EventEnvelope, FleetBaselineEnvelope, HeartbeatAgentStatusEnvelope,
    HeartbeatResourceUsageEnvelope, HeartbeatRuntimeEnvelope, HeartbeatZtnaSession,
    InventoryEnvelope, IocSignal, IocSignalBatch, PolicyEnvelope, ResponseEnvelope, ServerState,
    ThreatIntelVersionEnvelope, TlsConfig, TransportMode, ZtnaBookmarkEnvelope,
    ZtnaBookmarkListEnvelope,
};
