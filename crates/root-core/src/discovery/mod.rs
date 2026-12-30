pub mod artifact_group;
pub mod classifier;
pub mod engine;
pub mod finding;
pub mod git_safety;
pub mod lifecycle;
pub mod rules;
pub mod target;

pub use artifact_group::{default_audit_roots, derive_artifact_root, ArtifactGroup};
pub use classifier::ResourceClassifier;
pub use engine::{DiscoveryContext, DiscoveryEngine, DiscoveryFilter};
pub use finding::{DiscoveryFinding, DiscoveryReport, DiscoverySummary};
pub use git_safety::{GitSafetyCache, GitWorktreeStatus};
pub use lifecycle::{LifecycleAssessment, LifecycleState, ProcessAttribution};
pub use rules::{DiscoveryRule, RuleRegistry};
pub use target::{DiscoveryTargetId, TargetKind};
