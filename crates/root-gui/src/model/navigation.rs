use serde::{Deserialize, Serialize};

/// Supported top-level navigation destinations in Root's native interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NavigationItem {
    /// System health, memory, disk gauges, and storage breakdown overview.
    Overview,
    /// Grouped artifact audit and cleanup explorer (AI agents, package caches, build trees).
    Resources,
    /// Dedicated Quarantine Vault for conflict-aware Undo and verified Purge.
    Vault,
    /// Live runtime inspector combining Processes (with Stop Orphan) and Mode C Activity.
    Processes,
    /// Application preferences, persisted theme, and Mode B scheduled inspections.
    Settings,
}

impl NavigationItem {
    /// Returns all available navigation items in standard 5-tab order.
    pub const ALL: [NavigationItem; 5] = [
        NavigationItem::Overview,
        NavigationItem::Resources,
        NavigationItem::Vault,
        NavigationItem::Processes,
        NavigationItem::Settings,
    ];

    /// Returns the human-readable display title.
    pub fn title(&self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Resources => "Audit & Cleanup",
            Self::Vault => "Quarantine Vault",
            Self::Processes => "Processes & Live",
            Self::Settings => "Settings & Schedule",
        }
    }

    /// Returns the descriptive subtitle for this view in the content header.
    pub fn subtitle(&self) -> &'static str {
        match self {
            Self::Overview => "Disk, Memory & Agent Footprint Command Center",
            Self::Resources => "Grouped Agent Scratchpads, Package Caches & Build Trees",
            Self::Vault => "Reversible Quarantine Staging, Undo & Vault Purge",
            Self::Processes => "Workstation Processes (PSS/USS, Stop Orphan) & Live Mode C",
            Self::Settings => "Theme Preferences, Mode B Timers & Guardian Invariants",
        }
    }

    /// Returns the libadwaita/Freedesktop icon name.
    pub fn icon_name(&self) -> &'static str {
        match self {
            Self::Overview => "view-dashboard-symbolic",
            Self::Resources => "drive-harddisk-symbolic",
            Self::Vault => "user-trash-symbolic",
            Self::Processes => "utilities-system-monitor-symbolic",
            Self::Settings => "emblem-system-symbolic",
        }
    }

    /// Returns the internal stack page identifier for GTK/libadwaita view stacks.
    pub fn page_id(&self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Resources => "resources",
            Self::Vault => "vault",
            Self::Processes => "processes",
            Self::Settings => "settings",
        }
    }

    /// Returns the keyboard accelerator shortcut (e.g. "`<Control>1`").
    pub fn accelerator(&self) -> &'static str {
        match self {
            Self::Overview => "<Control>1",
            Self::Resources => "<Control>2",
            Self::Vault => "<Control>3",
            Self::Processes => "<Control>4",
            Self::Settings => "<Control>5",
        }
    }

    /// Returns the index of this item in the navigation bar.
    pub fn index(&self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Resources => 1,
            Self::Vault => 2,
            Self::Processes => 3,
            Self::Settings => 4,
        }
    }

    /// Resolves a navigation item from its page identifier.
    pub fn from_page_id(id: &str) -> Option<Self> {
        match id {
            "overview" => Some(Self::Overview),
            "resources" | "agents" => Some(Self::Resources),
            "vault" => Some(Self::Vault),
            "processes" | "activity" => Some(Self::Processes),
            "settings" | "schedule" => Some(Self::Settings),
            _ => None,
        }
    }
}

/// Navigation state tracker supporting forward/backward history and active tab changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavigationState {
    current: NavigationItem,
    history: Vec<NavigationItem>,
    max_history: usize,
}

impl Default for NavigationState {
    fn default() -> Self {
        Self {
            current: NavigationItem::Overview,
            history: Vec::new(),
            max_history: 32,
        }
    }
}

impl NavigationState {
    /// Creates a new navigation state starting at the specified item.
    pub fn new(initial: NavigationItem) -> Self {
        Self {
            current: initial,
            history: Vec::new(),
            max_history: 32,
        }
    }

    /// Returns the currently active navigation item.
    pub fn current(&self) -> NavigationItem {
        self.current
    }

    /// Navigates to a new item, recording previous item in history.
    pub fn navigate_to(&mut self, item: NavigationItem) {
        if self.current != item {
            self.history.push(self.current);
            if self.history.len() > self.max_history {
                self.history.remove(0);
            }
            self.current = item;
        }
    }

    /// Navigates back to the previously active navigation item, if any.
    pub fn navigate_back(&mut self) -> bool {
        if let Some(prev) = self.history.pop() {
            self.current = prev;
            true
        } else {
            false
        }
    }

    /// Returns true if backwards navigation is possible.
    pub fn can_navigate_back(&self) -> bool {
        !self.history.is_empty()
    }
}
