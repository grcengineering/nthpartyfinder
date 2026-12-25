// checkpoint.rs - Resume interrupted analysis feature (E004)
//
// This module provides checkpoint save/load functionality for long-running
// analyses. When Ctrl+C is pressed or the analysis is interrupted, the
// checkpoint is saved. On restart, the user can resume from the checkpoint.

use anyhow::Result;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Checkpoint file name - hidden file to avoid cluttering output directory
pub const CHECKPOINT_FILENAME: &str = ".nthpartyfinder-checkpoint.json";

/// Current checkpoint format version - bump when making breaking changes
pub const CHECKPOINT_VERSION: u32 = 2;

/// Analysis checkpoint containing all state needed to resume an interrupted analysis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Checkpoint format version for compatibility checking
    pub version: u32,

    /// UTC timestamp when checkpoint was created
    pub created_at: Timestamp,

    /// The root domain being analyzed
    pub root_domain: String,

    /// The root organization name (if resolved)
    pub root_organization: Option<String>,

    /// Maximum depth setting (None = unlimited)
    pub max_depth: Option<u32>,

    /// Current analysis depth reached so far
    pub current_depth_reached: u32,

    /// Domains that have been fully processed
    pub completed_domains: HashSet<String>,

    /// Domains that are pending processing (queued but not started)
    pub pending_domains: Vec<PendingDomain>,

    /// Discovered vendor domain -> organization name mappings
    pub discovered_vendors: HashMap<String, String>,

    /// Number of results written to disk so far
    pub results_count: usize,

    /// Path to the disk-backed results file (zstd-compressed JSONL)
    #[serde(default)]
    pub results_file: String,

    /// Analysis settings hash to verify same settings on resume
    pub settings_hash: String,

    /// Output directory where checkpoint is stored
    #[serde(skip)]
    pub checkpoint_dir: Option<PathBuf>,
}

/// A domain pending processing with its analysis context
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDomain {
    /// The domain to analyze
    pub domain: String,

    /// Depth at which to analyze this domain
    pub depth: u32,

    /// Customer domain that discovered this vendor
    pub customer_domain: String,

    /// Customer organization name
    pub customer_organization: String,
}

impl Checkpoint {
    /// Create a new checkpoint for starting an analysis
    pub fn new(
        root_domain: String,
        root_organization: Option<String>,
        max_depth: Option<u32>,
        settings_hash: String,
    ) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            created_at: Timestamp::now(),
            root_domain,
            root_organization,
            max_depth,
            current_depth_reached: 0,
            completed_domains: HashSet::new(),
            pending_domains: Vec::new(),
            discovered_vendors: HashMap::new(),
            results_count: 0,
            results_file: String::new(),
            settings_hash,
            checkpoint_dir: None,
        }
    }

    /// Get the checkpoint file path for a given output directory
    pub fn get_checkpoint_path(output_dir: &Path) -> PathBuf {
        output_dir.join(CHECKPOINT_FILENAME)
    }

    /// Check if a checkpoint file exists in the given directory
    pub fn exists(output_dir: &Path) -> bool {
        Self::get_checkpoint_path(output_dir).exists()
    }

    /// Load a checkpoint from the given output directory.
    /// Returns an error if the checkpoint version is incompatible (M012 fix).
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn load(output_dir: &Path) -> Result<Self> {
        let path = Self::get_checkpoint_path(output_dir);
        let content = std::fs::read_to_string(&path)?;
        let mut checkpoint: Checkpoint = serde_json::from_str(&content)?;
        if checkpoint.version != CHECKPOINT_VERSION {
            anyhow::bail!(
                "Incompatible checkpoint version: file has version {} but current version is {}. \
                 Delete the checkpoint file to start fresh.",
                checkpoint.version,
                CHECKPOINT_VERSION
            );
        }
        checkpoint.checkpoint_dir = Some(output_dir.to_path_buf());
        Ok(checkpoint)
    }

    /// Save the checkpoint to its output directory using atomic write
    /// (write to temp file, then rename to prevent corruption on interrupt)
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn save(&self, output_dir: &Path) -> Result<()> {
        let path = Self::get_checkpoint_path(output_dir);
        let temp_path = output_dir.join(".nthpartyfinder-checkpoint.tmp");
        let content = serde_json::to_string_pretty(self)?;

        // Write to temporary file first, then fsync to ensure data is flushed to disk (H007 fix)
        {
            let mut file = std::fs::File::create(&temp_path)?;
            std::io::Write::write_all(&mut file, content.as_bytes())?;
            file.sync_all()?; // Ensure data is flushed before rename
        }

        // Atomically rename temp file to final checkpoint file
        // On most filesystems, rename is atomic
        std::fs::rename(&temp_path, &path)?;

        Ok(())
    }

    /// Save checkpoint with a specific timestamp (for testing)
    pub fn save_with_timestamp(&mut self, output_dir: &Path) -> Result<()> {
        self.created_at = Timestamp::now();
        self.save(output_dir)
    }

    /// Delete the checkpoint file (called on successful completion)
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub fn delete(output_dir: &Path) -> Result<()> {
        let path = Self::get_checkpoint_path(output_dir);
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }

    /// Check if this checkpoint is compatible with the given settings
    pub fn is_compatible(&self, root_domain: &str, settings_hash: &str) -> bool {
        self.root_domain == root_domain && self.settings_hash == settings_hash
    }

    /// Mark a domain as completed
    pub fn mark_completed(&mut self, domain: &str) {
        self.completed_domains.insert(domain.to_string());
        // Remove from pending if present
        self.pending_domains.retain(|p| p.domain != domain);
    }

    /// Check if a domain has been completed
    pub fn is_completed(&self, domain: &str) -> bool {
        self.completed_domains.contains(domain)
    }

    /// Add a pending domain to process
    pub fn add_pending(&mut self, pending: PendingDomain) {
        // Only add if not already completed or pending
        if !self.completed_domains.contains(&pending.domain)
            && !self
                .pending_domains
                .iter()
                .any(|p| p.domain == pending.domain)
        {
            self.pending_domains.push(pending);
        }
    }

    /// Get the next pending domain to process (if any)
    pub fn pop_pending(&mut self) -> Option<PendingDomain> {
        self.pending_domains.pop()
    }

    /// Record a discovered vendor mapping
    pub fn record_vendor(&mut self, domain: String, organization: String) {
        self.discovered_vendors.insert(domain, organization);
    }

    /// Get summary statistics for the checkpoint
    pub fn summary(&self) -> CheckpointSummary {
        CheckpointSummary {
            root_domain: self.root_domain.clone(),
            created_at: self.created_at,
            completed_count: self.completed_domains.len(),
            pending_count: self.pending_domains.len(),
            results_count: self.results_count,
            depth_reached: self.current_depth_reached,
            max_depth: self.max_depth,
        }
    }
}

/// Summary of checkpoint state for display
#[derive(Debug, Clone)]
pub struct CheckpointSummary {
    pub root_domain: String,
    pub created_at: Timestamp,
    pub completed_count: usize,
    pub pending_count: usize,
    pub results_count: usize,
    pub depth_reached: u32,
    pub max_depth: Option<u32>,
}

impl std::fmt::Display for CheckpointSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Checkpoint for '{}' - {} domains processed, {} pending, {} results (depth {}/{})",
            self.root_domain,
            self.completed_count,
            self.pending_count,
            self.results_count,
            self.depth_reached,
            self.max_depth
                .map(|d| d.to_string())
                .unwrap_or("unlimited".to_string())
        )
    }
}

/// Generate a settings hash for checkpoint compatibility checking
/// This ensures we don't try to resume with different analysis settings
pub fn generate_settings_hash(
    max_depth: Option<u32>,
    subprocessor_enabled: bool,
    subdomain_enabled: bool,
    saas_tenant_enabled: bool,
    ct_enabled: bool,
    web_org_enabled: bool,
    web_traffic_enabled: bool,
) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    max_depth.hash(&mut hasher);
    subprocessor_enabled.hash(&mut hasher);
    subdomain_enabled.hash(&mut hasher);
    saas_tenant_enabled.hash(&mut hasher);
    ct_enabled.hash(&mut hasher);
    web_org_enabled.hash(&mut hasher);
    web_traffic_enabled.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// Resume mode options
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum ResumeMode {
    /// Prompt user if checkpoint exists
    #[default]
    Prompt,
    /// Auto-resume if checkpoint exists
    AutoResume,
    /// Start fresh, ignore any existing checkpoint
    Fresh,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_checkpoint_creation() {
        let checkpoint = Checkpoint::new(
            "example.com".to_string(),
            Some("Example Inc".to_string()),
            Some(3),
            "abc123".to_string(),
        );

        assert_eq!(checkpoint.version, CHECKPOINT_VERSION);
        assert_eq!(checkpoint.root_domain, "example.com");
        assert_eq!(
            checkpoint.root_organization,
            Some("Example Inc".to_string())
        );
        assert_eq!(checkpoint.max_depth, Some(3));
        assert_eq!(checkpoint.current_depth_reached, 0);
        assert!(checkpoint.completed_domains.is_empty());
        assert!(checkpoint.pending_domains.is_empty());
        assert_eq!(checkpoint.results_count, 0);
        assert!(checkpoint.results_file.is_empty());
    }

    #[test]
    fn test_checkpoint_save_and_load() {
        let temp_dir = TempDir::new().unwrap();
        let output_dir = temp_dir.path();

        // Create and populate checkpoint
        let mut checkpoint = Checkpoint::new(
            "example.com".to_string(),
            Some("Example Inc".to_string()),
            Some(3),
            "abc123".to_string(),
        );

        checkpoint.mark_completed("example.com");
        checkpoint.add_pending(PendingDomain {
            domain: "vendor1.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example Inc".to_string(),
        });
        checkpoint.record_vendor("vendor1.com".to_string(), "Vendor One".to_string());
        checkpoint.results_count = 42;
        checkpoint.results_file = "/tmp/test-results.jsonl.zst".to_string();

        // Save checkpoint
        checkpoint.save(output_dir).unwrap();

        // Verify file exists
        assert!(Checkpoint::exists(output_dir));

        // Load checkpoint
        let loaded = Checkpoint::load(output_dir).unwrap();

        assert_eq!(loaded.version, CHECKPOINT_VERSION);
        assert_eq!(loaded.root_domain, "example.com");
        assert_eq!(loaded.root_organization, Some("Example Inc".to_string()));
        assert_eq!(loaded.max_depth, Some(3));
        assert!(loaded.completed_domains.contains("example.com"));
        assert_eq!(loaded.pending_domains.len(), 1);
        assert_eq!(loaded.pending_domains[0].domain, "vendor1.com");
        assert_eq!(
            loaded.discovered_vendors.get("vendor1.com"),
            Some(&"Vendor One".to_string())
        );
        assert_eq!(loaded.results_count, 42);
        assert_eq!(loaded.results_file, "/tmp/test-results.jsonl.zst");
    }

    #[test]
    fn test_checkpoint_delete() {
        let temp_dir = TempDir::new().unwrap();
        let output_dir = temp_dir.path();

        let checkpoint =
            Checkpoint::new("example.com".to_string(), None, None, "abc123".to_string());

        checkpoint.save(output_dir).unwrap();
        assert!(Checkpoint::exists(output_dir));

        Checkpoint::delete(output_dir).unwrap();
        assert!(!Checkpoint::exists(output_dir));
    }

    #[test]
    fn test_checkpoint_compatibility() {
        let checkpoint = Checkpoint::new(
            "example.com".to_string(),
            None,
            Some(3),
            "abc123".to_string(),
        );

        // Same domain and settings - compatible
        assert!(checkpoint.is_compatible("example.com", "abc123"));

        // Different domain - not compatible
        assert!(!checkpoint.is_compatible("other.com", "abc123"));

        // Different settings - not compatible
        assert!(!checkpoint.is_compatible("example.com", "xyz789"));
    }

    #[test]
    fn test_mark_completed_removes_from_pending() {
        let mut checkpoint =
            Checkpoint::new("example.com".to_string(), None, None, "abc123".to_string());

        // Add pending domain
        checkpoint.add_pending(PendingDomain {
            domain: "vendor.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example Inc".to_string(),
        });

        assert_eq!(checkpoint.pending_domains.len(), 1);

        // Mark as completed
        checkpoint.mark_completed("vendor.com");

        // Should be in completed and removed from pending
        assert!(checkpoint.is_completed("vendor.com"));
        assert!(checkpoint.pending_domains.is_empty());
    }

    #[test]
    fn test_add_pending_deduplication() {
        let mut checkpoint =
            Checkpoint::new("example.com".to_string(), None, None, "abc123".to_string());

        let pending = PendingDomain {
            domain: "vendor.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example Inc".to_string(),
        };

        // Add same domain twice
        checkpoint.add_pending(pending.clone());
        checkpoint.add_pending(pending.clone());

        // Should only have one entry
        assert_eq!(checkpoint.pending_domains.len(), 1);

        // Mark as completed and try to add again
        checkpoint.mark_completed("vendor.com");
        checkpoint.add_pending(pending);

        // Should still be empty (domain is completed)
        assert!(checkpoint.pending_domains.is_empty());
    }

    #[test]
    fn test_depth_tracking() {
        let mut checkpoint = Checkpoint::new(
            "example.com".to_string(),
            None,
            Some(5),
            "abc123".to_string(),
        );

        assert_eq!(checkpoint.current_depth_reached, 0);

        checkpoint.current_depth_reached = 1;
        assert_eq!(checkpoint.current_depth_reached, 1);

        checkpoint.current_depth_reached = 3;
        assert_eq!(checkpoint.current_depth_reached, 3);
    }

    #[test]
    fn test_settings_hash() {
        let hash1 = generate_settings_hash(Some(3), true, true, false, false, true, false);
        let hash2 = generate_settings_hash(Some(3), true, true, false, false, true, false);
        let hash3 = generate_settings_hash(Some(3), true, true, true, false, true, false); // saas changed

        // Same settings should produce same hash
        assert_eq!(hash1, hash2);

        // Different settings should produce different hash
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_checkpoint_summary() {
        let mut checkpoint = Checkpoint::new(
            "example.com".to_string(),
            Some("Example Inc".to_string()),
            Some(3),
            "abc123".to_string(),
        );

        checkpoint.mark_completed("domain1.com");
        checkpoint.mark_completed("domain2.com");
        checkpoint.add_pending(PendingDomain {
            domain: "pending.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example Inc".to_string(),
        });
        checkpoint.results_count = 2;
        checkpoint.current_depth_reached = 2;

        let summary = checkpoint.summary();

        assert_eq!(summary.root_domain, "example.com");
        assert_eq!(summary.completed_count, 2);
        assert_eq!(summary.pending_count, 1);
        assert_eq!(summary.results_count, 2);
        assert_eq!(summary.depth_reached, 2);
        assert_eq!(summary.max_depth, Some(3));
    }

    // ====================================================================
    // Additional tests for uncovered paths
    // ====================================================================

    #[test]
    fn test_save_with_timestamp() {
        let temp_dir = TempDir::new().unwrap();
        let output_dir = temp_dir.path();

        let mut checkpoint =
            Checkpoint::new("example.com".to_string(), None, None, "abc".to_string());
        let before = checkpoint.created_at;

        // Small delay to ensure timestamp differs
        std::thread::sleep(std::time::Duration::from_millis(10));

        checkpoint.save_with_timestamp(output_dir).unwrap();

        // Timestamp should have been updated
        assert!(checkpoint.created_at >= before);

        // File should exist and be loadable
        let loaded = Checkpoint::load(output_dir).unwrap();
        assert_eq!(loaded.root_domain, "example.com");
    }

    #[test]
    fn test_checkpoint_summary_display() {
        let mut checkpoint =
            Checkpoint::new("example.com".to_string(), None, Some(5), "hash".to_string());
        checkpoint.mark_completed("d1.com");
        checkpoint.mark_completed("d2.com");
        checkpoint.add_pending(PendingDomain {
            domain: "p1.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example".to_string(),
        });
        checkpoint.results_count = 10;
        checkpoint.current_depth_reached = 3;

        let summary = checkpoint.summary();
        let display = format!("{}", summary);

        assert!(display.contains("example.com"));
        assert!(display.contains("2 domains processed"));
        assert!(display.contains("1 pending"));
        assert!(display.contains("10 results"));
        assert!(display.contains("depth 3/5"));
    }

    #[test]
    fn test_checkpoint_summary_display_unlimited_depth() {
        let checkpoint = Checkpoint::new(
            "test.com".to_string(),
            None,
            None, // unlimited
            "hash".to_string(),
        );

        let summary = checkpoint.summary();
        let display = format!("{}", summary);
        assert!(display.contains("depth 0/unlimited"));
    }

    #[test]
    fn test_checkpoint_incompatible_version() {
        let temp_dir = TempDir::new().unwrap();
        let output_dir = temp_dir.path();

        // Create a checkpoint, then manually modify its version
        let checkpoint = Checkpoint::new("example.com".to_string(), None, None, "hash".to_string());
        checkpoint.save(output_dir).unwrap();

        // Read, modify version, and write back
        let path = Checkpoint::get_checkpoint_path(output_dir);
        let content = std::fs::read_to_string(&path).unwrap();
        let modified = content.replace(
            &format!("\"version\": {}", CHECKPOINT_VERSION),
            &format!("\"version\": {}", CHECKPOINT_VERSION + 99),
        );
        std::fs::write(&path, modified).unwrap();

        // Loading should fail with incompatible version
        let result = Checkpoint::load(output_dir);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Incompatible checkpoint version"));
    }

    #[test]
    fn test_checkpoint_delete_nonexistent_is_ok() {
        let temp_dir = TempDir::new().unwrap();
        let output_dir = temp_dir.path();

        // No checkpoint file exists
        assert!(!Checkpoint::exists(output_dir));

        // Delete should succeed (no-op)
        let result = Checkpoint::delete(output_dir);
        assert!(result.is_ok());
    }

    #[test]
    fn test_checkpoint_exists_false_initially() {
        let temp_dir = TempDir::new().unwrap();
        assert!(!Checkpoint::exists(temp_dir.path()));
    }

    #[test]
    fn test_checkpoint_get_checkpoint_path() {
        let path = Checkpoint::get_checkpoint_path(std::path::Path::new("/tmp/test"));
        assert!(path.to_string_lossy().contains(CHECKPOINT_FILENAME));
    }

    #[test]
    fn test_resume_mode_default() {
        let mode = ResumeMode::default();
        assert_eq!(mode, ResumeMode::Prompt);
    }

    #[test]
    fn test_resume_mode_equality() {
        assert_eq!(ResumeMode::Prompt, ResumeMode::Prompt);
        assert_eq!(ResumeMode::AutoResume, ResumeMode::AutoResume);
        assert_eq!(ResumeMode::Fresh, ResumeMode::Fresh);
        assert_ne!(ResumeMode::Prompt, ResumeMode::AutoResume);
        assert_ne!(ResumeMode::Prompt, ResumeMode::Fresh);
    }

    #[test]
    fn test_pop_pending() {
        let mut checkpoint =
            Checkpoint::new("example.com".to_string(), None, None, "abc123".to_string());

        checkpoint.add_pending(PendingDomain {
            domain: "vendor1.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example Inc".to_string(),
        });
        checkpoint.add_pending(PendingDomain {
            domain: "vendor2.com".to_string(),
            depth: 2,
            customer_domain: "example.com".to_string(),
            customer_organization: "Example Inc".to_string(),
        });

        assert_eq!(checkpoint.pending_domains.len(), 2);

        let popped = checkpoint.pop_pending();
        assert!(popped.is_some());
        assert_eq!(checkpoint.pending_domains.len(), 1);

        let popped = checkpoint.pop_pending();
        assert!(popped.is_some());
        assert_eq!(checkpoint.pending_domains.len(), 0);

        let popped = checkpoint.pop_pending();
        assert!(popped.is_none());
    }

    #[test]
    fn test_checkpoint_deserializes_legacy_chrono_timestamps() {
        let make_json = |created_at: &str| {
            format!(
                r#"{{
                    "version": {CHECKPOINT_VERSION},
                    "created_at": "{created_at}",
                    "root_domain": "example.com",
                    "root_organization": "Example Inc",
                    "max_depth": 2,
                    "current_depth_reached": 1,
                    "completed_domains": ["example.com"],
                    "pending_domains": [],
                    "discovered_vendors": {{}},
                    "results_count": 3,
                    "results_file": "",
                    "settings_hash": "deadbeef01234567"
                }}"#
            )
        };

        let cases = [
            (
                "2026-11-20T14:32:05.123456789Z",
                "2026-11-20T14:32:05.123456789Z",
            ),
            ("2026-11-20T14:32:05Z", "2026-11-20T14:32:05Z"),
            ("2026-11-20T14:32:05.500+00:00", "2026-11-20T14:32:05.5Z"),
            ("2026-11-20T16:32:05+02:00", "2026-11-20T14:32:05Z"),
        ];

        for (input, expected_roundtrip) in cases {
            let cp: Checkpoint = serde_json::from_str(&make_json(input)).unwrap();
            let serialized = serde_json::to_value(&cp).unwrap();
            assert_eq!(serialized["created_at"], expected_roundtrip);
            assert_eq!(
                cp.created_at.strftime("%Y-%m-%d %H:%M:%S UTC").to_string(),
                "2026-11-20 14:32:05 UTC"
            );
        }

        let from_offset: Checkpoint =
            serde_json::from_str(&make_json("2026-11-20T14:32:05.500+00:00")).unwrap();
        let from_zulu: Checkpoint =
            serde_json::from_str(&make_json("2026-11-20T14:32:05.5Z")).unwrap();
        assert_eq!(from_offset.created_at, from_zulu.created_at);
    }
}
