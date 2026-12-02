pub mod apply;
pub mod diff;
pub mod mountinfo;
pub mod runner;

pub use apply::{apply_changes, cleanup_scratch, ApplyReport};
pub use diff::{
    analyze_overlay_changes, format_change_summary, format_unified_diff, ChangeKind, SandboxChange,
    SandboxDiff,
};
pub use runner::{run_sandbox_init, run_whatif, WhatifOptions, WhatifResult};
