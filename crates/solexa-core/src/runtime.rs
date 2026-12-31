use crate::models::{ExecutionJob, JobStatus, LifecycleStage, SystemResources};
use crate::CoreError;
use chrono::Utc;
use sysinfo::{Disks, System};

/// Samples live OS hardware telemetry (CPU %, RAM, storage) using `sysinfo`.
/// Reports `gpu_telemetry_available: false` and zeroed GPU metrics honestly unless
/// a real accelerator telemetry hook is present rather than inventing fake GPU numbers.
pub fn probe_system_resources(active_model: &str, queue_depth: u32) -> SystemResources {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpu_pct = sys.global_cpu_usage().round().clamp(0.0, 100.0) as u8;
    let bytes_to_gb = |b: u64| ((b as f64 / 1_073_741_824.0) * 10.0).round() as f32 / 10.0;

    let ram_used_gb = bytes_to_gb(sys.used_memory());
    let ram_total_gb = bytes_to_gb(sys.total_memory()).max(0.1);

    let disks = Disks::new_with_refreshed_list();
    let total_disk: u64 = disks.list().iter().map(|d| d.total_space()).sum();
    let avail_disk: u64 = disks.list().iter().map(|d| d.available_space()).sum();
    let used_disk = total_disk.saturating_sub(avail_disk);

    SystemResources {
        cpu_pct,
        ram_used_gb,
        ram_total_gb,
        gpu_pct: 0,
        vram_used_gb: 0.0,
        vram_total_gb: 0.0,
        storage_used_gb: bytes_to_gb(used_disk),
        storage_total_gb: bytes_to_gb(total_disk).max(0.1),
        active_model: active_model.to_string(),
        queue_depth,
        gpu_telemetry_available: false,
        sampled_at: Utc::now().to_rfc3339(),
    }
}

pub struct JobOrchestrator {
    pub max_concurrency: usize,
    pub jobs: Vec<ExecutionJob>,
}

impl JobOrchestrator {
    pub fn new(max_concurrency: usize, initial: Vec<ExecutionJob>) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            jobs: initial,
        }
    }

    pub fn enqueue(
        &mut self,
        investigation_id: &str,
        stage: LifecycleStage,
        priority: u8,
        max_retries: u32,
    ) -> ExecutionJob {
        let now = Utc::now().to_rfc3339();
        let job = ExecutionJob {
            id: format!(
                "job-{}-{}",
                self.jobs.len() + 1,
                Utc::now().timestamp_millis()
            ),
            investigation_id: investigation_id.to_string(),
            stage,
            priority: priority.min(10),
            status: JobStatus::Queued,
            attempts: 0,
            max_retries,
            error_message: None,
            created_at: now.clone(),
            updated_at: now,
        };
        self.jobs.push(job.clone());
        job
    }

    pub fn active_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|j| j.status == JobStatus::Running)
            .count()
    }

    pub fn claim_next_queued(&mut self) -> Option<ExecutionJob> {
        if self.active_count() >= self.max_concurrency {
            return None;
        }
        let best_idx = self
            .jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| j.status == JobStatus::Queued)
            .max_by(|(_, a), (_, b)| a.priority.cmp(&b.priority))
            .map(|(idx, _)| idx)?;

        let job = &mut self.jobs[best_idx];
        job.status = JobStatus::Running;
        job.attempts += 1;
        job.updated_at = Utc::now().to_rfc3339();
        Some(job.clone())
    }

    pub fn cancel_job(&mut self, job_id: &str) -> Result<ExecutionJob, CoreError> {
        let job = self
            .jobs
            .iter_mut()
            .find(|j| j.id == job_id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown job '{job_id}'.")))?;
        if matches!(job.status, JobStatus::Completed | JobStatus::Cancelled) {
            return Err(CoreError::Validation(format!(
                "Cannot cancel terminal job '{job_id}'."
            )));
        }
        job.status = JobStatus::Cancelled;
        job.updated_at = Utc::now().to_rfc3339();
        Ok(job.clone())
    }

    pub fn fail_or_retry(&mut self, job_id: &str, err: &str) -> Result<ExecutionJob, CoreError> {
        let job = self
            .jobs
            .iter_mut()
            .find(|j| j.id == job_id)
            .ok_or_else(|| CoreError::Validation(format!("Unknown job '{job_id}'.")))?;
        job.error_message = Some(err.to_string());
        job.updated_at = Utc::now().to_rfc3339();
        job.status = if job.attempts <= job.max_retries {
            JobStatus::Queued
        } else {
            JobStatus::Failed
        };
        Ok(job.clone())
    }
}
