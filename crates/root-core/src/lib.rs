//! Root Core: Domain models, classification policies, and synthetic testing fixtures.
//!
//! This crate contains pure, deterministic domain logic and data structures with zero platform
//! or GUI dependencies.

pub mod discovery;
pub mod error;
#[cfg(any(test, feature = "fixtures"))]
pub mod fixtures;
pub mod model;
pub mod treemap;

pub use discovery::{
    default_audit_roots, derive_artifact_root, ArtifactGroup, DiscoveryContext, DiscoveryEngine,
    DiscoveryFilter, DiscoveryFinding, DiscoveryReport, DiscoveryRule, DiscoverySummary,
    DiscoveryTargetId, GitSafetyCache, GitWorktreeStatus, LifecycleAssessment, LifecycleState,
    ProcessAttribution, ResourceClassifier, RuleRegistry, TargetKind,
};
pub use error::{Result, RootError};
#[cfg(any(test, feature = "fixtures"))]
pub use fixtures::SyntheticFixture;
pub use model::*;
