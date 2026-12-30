#[cfg(feature = "gtk")]
pub mod activity;
#[cfg(feature = "gtk")]
pub mod agents;
#[cfg(feature = "gtk")]
pub mod overview;
#[cfg(feature = "gtk")]
pub mod processes;
#[cfg(feature = "gtk")]
pub mod resources;
#[cfg(feature = "gtk")]
pub mod schedule;
#[cfg(feature = "gtk")]
pub mod settings;
#[cfg(feature = "gtk")]
pub mod vault;

#[cfg(feature = "gtk")]
pub use activity::{build_activity_view, build_activity_view_interactive, ActivityCallbacks};
#[cfg(feature = "gtk")]
pub use agents::build_agents_view;
#[cfg(feature = "gtk")]
pub use overview::{build_overview_view, build_overview_view_interactive, OverviewCallbacks};
#[cfg(feature = "gtk")]
pub use processes::{build_processes_view, build_processes_view_interactive, ProcessesCallbacks};
#[cfg(feature = "gtk")]
pub use resources::{build_resources_view, build_resources_view_interactive, ResourcesCallbacks};
#[cfg(feature = "gtk")]
pub use schedule::{build_schedule_view, build_schedule_view_interactive, ScheduleCallbacks};
#[cfg(feature = "gtk")]
pub use settings::{build_settings_view, build_settings_view_interactive, SettingsCallbacks};
#[cfg(feature = "gtk")]
pub use vault::{build_vault_view, VaultCallbacks};
