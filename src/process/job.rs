use std::mem::size_of;
use std::os::windows::io::AsRawHandle;

use anyhow::{Context, Result};
use tokio::process::Child;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

#[derive(Debug)]
pub struct JobObject {
    handle: HANDLE,
}

unsafe impl Send for JobObject {}
unsafe impl Sync for JobObject {}

impl JobObject {

    pub fn new() -> Result<Self> {
        unsafe {
            let handle = CreateJobObjectW(None, PCWSTR::null())
                .context("CreateJobObjectW syscall failed")?;

            if handle.is_invalid() {
                anyhow::bail!("CreateJobObjectW returned an invalid HANDLE");
            }

            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let set_res = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );

            if let Err(err) = set_res {
                let _ = CloseHandle(handle);
                return Err(err).context(
                    "SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) failed",
                );
            }

            Ok(Self { handle })
        }
    }

    pub fn assign_child(&self, child: &Child) -> Result<()> {
        let raw = child
            .raw_handle()
            .context("Child process handle unavailable (already exited?)")?;
        let proc_handle = HANDLE(raw);

        unsafe {
            AssignProcessToJobObject(self.handle, proc_handle)
                .context("AssignProcessToJobObject failed on child handle")?;
        }
        Ok(())
    }

    pub fn assign_pid(&self, pid: u32) -> Result<()> {
        unsafe {
            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid)
                .with_context(|| format!("OpenProcess failed for PID {pid}"))?;

            let res = AssignProcessToJobObject(self.handle, proc_handle);
            let _ = CloseHandle(proc_handle);

            res.with_context(|| format!("AssignProcessToJobObject failed for PID {pid}"))?;
        }
        Ok(())
    }

    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        if self.handle.is_invalid() {
            return Ok(());
        }
        unsafe {
            TerminateJobObject(self.handle, exit_code)
                .context("TerminateJobObject syscall failed")?;
        }
        Ok(())
    }

    pub fn as_handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {

                let _ = TerminateJobObject(self.handle, 1);
                let _ = CloseHandle(self.handle);
            }
            self.handle = HANDLE::default();
        }
    }
}
