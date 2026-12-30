pub mod artifact_group;
pub mod classifier;
pub mod custom_rules;
pub mod engine;
pub mod finding;
pub mod git_safety;
pub mod lifecycle;
pub mod ml_models;
pub mod rules;
pub mod scan_history;
pub mod target;
pub mod worktrees;

pub use artifact_group::{default_audit_roots, derive_artifact_root, ArtifactGroup};
pub use classifier::ResourceClassifier;
pub use custom_rules::{
    default_user_rules_dir, load_user_rules_from_dir, resolve_custom_rule_path, CustomRuleSpec,
};
pub use engine::{DiscoveryContext, DiscoveryEngine, DiscoveryFilter};
pub use finding::{DiscoveryFinding, DiscoveryReport, DiscoverySummary};
pub use git_safety::{GitSafetyCache, GitWorktreeStatus};
pub use lifecycle::{LifecycleAssessment, LifecycleState, ProcessAttribution};
pub use ml_models::{MlModelEntry, MlModelReport, MlModelScanner};
pub use rules::{DiscoveryRule, RuleRegistry};
pub use scan_history::{ScanDiff, ScanSnapshot};
pub use target::{DiscoveryTargetId, TargetKind};
pub use worktrees::{WorktreeAnalyzer, WorktreeEntry, WorktreeVerdict};
