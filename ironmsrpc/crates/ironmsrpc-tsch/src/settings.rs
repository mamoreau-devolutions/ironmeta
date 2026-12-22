//! The settings of a task ([MS-TSCH] 2.5.4).

use core::time::Duration;

use ironmsrpc_core::Uuid;

use crate::value::{names, section};

names! {
    /// `MultipleInstancesPolicy`: what a trigger does while the task runs.
    pub enum InstancesPolicy {
        /// Starts another instance.
        Parallel = "Parallel",
        /// Starts another instance after this one.
        Queue = "Queue",
        /// Does nothing.
        IgnoreNew = "IgnoreNew",
        /// Stops the instance and starts another.
        StopExisting = "StopExisting",
    }
}

section! {
    /// How and when the task may run ([MS-TSCH] 2.5.4). The defaults are those of the schema.
    pub struct TaskSettings {
        /// Whether a user may start the task. True by default.
        pub allow_start_on_demand: Option<bool> = "AllowStartOnDemand",
        pub restart_on_failure: Option<RestartSettings> = "RestartOnFailure",
        /// [`InstancesPolicy::IgnoreNew`] by default.
        pub multiple_instances_policy: Option<InstancesPolicy> = "MultipleInstancesPolicy",
        /// True by default.
        pub disallow_start_if_on_batteries: Option<bool> = "DisallowStartIfOnBatteries",
        /// True by default.
        pub stop_if_going_on_batteries: Option<bool> = "StopIfGoingOnBatteries",
        /// Whether the task may be killed at the end of its time. True by default.
        pub allow_hard_terminate: Option<bool> = "AllowHardTerminate",
        /// Whether the task starts as soon as it can after a start that was missed. False by default.
        pub start_when_available: Option<bool> = "StartWhenAvailable",
        pub network_profile_name: Option<String> = "NetworkProfileName",
        /// False by default.
        pub run_only_if_network_available: Option<bool> = "RunOnlyIfNetworkAvailable",
        /// Whether the task wakes the computer. False by default.
        pub wake_to_run: Option<bool> = "WakeToRun",
        /// True by default.
        pub enabled: Option<bool> = "Enabled",
        /// False by default.
        pub hidden: Option<bool> = "Hidden",
        /// How long after its last trigger expired the task is deleted. It needs a trigger with an end; without
        /// this, the task is kept.
        pub delete_expired_task_after: Option<Duration> = "DeleteExpiredTaskAfter",
        pub idle_settings: Option<IdleSettings> = "IdleSettings",
        /// The network that `run_only_if_network_available` is about.
        pub network_settings: Option<NetworkSettings> = "NetworkSettings",
        /// How long the task may run. Windows takes zero for no limit, and three days by default.
        pub execution_time_limit: Option<Duration> = "ExecutionTimeLimit",
        /// From 1, the highest, to 10. 7 by default.
        pub priority: Option<u32> = "Priority",
        /// Whether the task runs only as `idle_settings` says. False by default.
        pub run_only_if_idle: Option<bool> = "RunOnlyIfIdle",
        /// From version 1.3. False by default.
        pub use_unified_scheduling_engine: Option<bool> = "UseUnifiedSchedulingEngine",
        /// From version 1.3. False by default.
        pub disallow_start_on_remote_app_session: Option<bool> = "DisallowStartOnRemoteAppSession",
        /// From version 1.4.
        pub maintenance_settings: Option<MaintenanceSettings> = "MaintenanceSettings",
        /// From version 1.4: whether the task is disabled when the system starts. False by default.
        pub volatile: Option<bool> = "Volatile",
    }
}

section! {
    /// `RestartOnFailure`: both fields are required.
    pub struct RestartSettings {
        /// From 1 minute to 31 days.
        pub interval: Option<Duration> = "Interval",
        /// From 1 to 255.
        pub count: Option<u32> = "Count",
    }
}

section! {
    /// `IdleSettings`.
    pub struct IdleSettings {
        /// How long the computer must have been idle, of 1 minute at least.
        pub duration: Option<Duration> = "Duration",
        /// How long the task waits for that, of 1 minute at least.
        pub wait_timeout: Option<Duration> = "WaitTimeout",
        /// Whether the task stops when the computer is not idle any more.
        pub stop_on_idle_end: Option<bool> = "StopOnIdleEnd",
        /// Whether the task starts again when the computer is idle again.
        pub restart_on_idle: Option<bool> = "RestartOnIdle",
    }
}

section! {
    /// `NetworkSettings`.
    pub struct NetworkSettings {
        pub name: Option<String> = "Name",
        pub id: Option<Uuid> = "Id",
    }
}

section! {
    /// `MaintenanceSettings`: the task runs in the automatic maintenance of the system.
    pub struct MaintenanceSettings {
        /// How often the task runs, of 1 day at least. It is required.
        pub period: Option<Duration> = "Period",
        /// After how long without a run the task also runs outside of the regular maintenance. It is longer than
        /// the period.
        pub deadline: Option<Duration> = "Deadline",
        pub exclusive: Option<bool> = "Exclusive",
    }
}
