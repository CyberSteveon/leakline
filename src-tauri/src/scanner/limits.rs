#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_findings: usize,
    pub max_issues: usize,
    pub max_retained_scans: usize,
    pub max_active_scans: usize,
    pub max_file_size_bytes: u64,
    pub max_candidate_files: u64,
    pub max_discovery_entries: u64,
    pub max_directory_depth: usize,
    pub max_total_bytes_read: u64,
    pub max_external_scanner_runtime: u64,
    pub max_external_output_bytes: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_findings: 10_000,
            max_issues: 10_000,
            max_retained_scans: 4,
            max_active_scans: 2,
            max_file_size_bytes: 10 * 1024 * 1024,
            max_candidate_files: 100_000,
            max_discovery_entries: 1_000_000,
            max_directory_depth: 64,
            max_total_bytes_read: 1_000_000_000,
            max_external_scanner_runtime: 300,
            max_external_output_bytes: 50 * 1024 * 1024,
        }
    }
}
