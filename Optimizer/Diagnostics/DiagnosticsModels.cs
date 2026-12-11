using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Threading;

namespace Optimizer {
    public enum FaultSeverity {
        Info = 0,
        Warning = 1,
        Critical = 2
    }

    public enum FaultCategory {
        AppRuntime = 0,
        SystemPolicies = 1,
        WindowsServices = 2,
        NetworkStack = 3,
        RegistryAndShell = 4,
        SystemIntegrity = 5,
        StorageAndCache = 6,
        PosixSystem = 7
    }

    public enum FaultStatus {
        Detected = 0,
        Fixing = 1,
        Fixed = 2,
        Failed = 3,
        Ignored = 4,
        Simulated = 5
    }

    public enum FixSafety {
        SafeAuto = 0,
        Moderate = 1,
        ManualGuided = 2
    }

    public sealed class DiagnosticScanOptions {
        public bool FastMode { get; set; }
        public int MaxParallelism { get; set; }
        public bool DryRun { get; set; }

        public static DiagnosticScanOptions Default
        {
            get { return new DiagnosticScanOptions { FastMode = false, MaxParallelism = 0, DryRun = false }; }
        }
    }

    public sealed class ProbeExecutionSummary {
        public string ProbeId { get; set; }
        public string ProbeName { get; set; }
        public bool Skipped { get; set; }
        public string SkipReason { get; set; }
        public bool Heavy { get; set; }
        public long DurationMs { get; set; }
        public int FindingsCount { get; set; }
        public string Error { get; set; }
    }

    public sealed class FixOutcome {
        public bool Succeeded { get; set; }
        public string Summary { get; set; }
        public string RollbackId { get; set; }
        public bool RequiresRestart { get; set; }
        public bool Simulated { get; set; }

        public static FixOutcome Ok(string summary, string rollbackId = null, bool requiresRestart = false)
        {
            return new FixOutcome
            {
                Succeeded = true,
                Summary = summary ?? string.Empty,
                RollbackId = rollbackId,
                RequiresRestart = requiresRestart
            };
        }

        public static FixOutcome DryRunOk(string summary)
        {
            return new FixOutcome
            {
                Succeeded = true,
                Simulated = true,
                Summary = "[DRY-RUN] " + (summary ?? string.Empty)
            };
        }

        public static FixOutcome Fail(string summary)
        {
            return new FixOutcome
            {
                Succeeded = false,
                Summary = summary ?? string.Empty
            };
        }
    }

    public sealed class FaultFinding {
        public string Id { get; set; }
        public string RuleId { get; set; }
        public FaultCategory Category { get; set; }
        public FaultSeverity Severity { get; set; }
        public FixSafety Safety { get; set; }
        public string Title { get; set; }
        public string Description { get; set; }
        public string RootCause { get; set; }
        public string Evidence { get; set; }
        public string RecommendedAction { get; set; }
        public FaultStatus Status { get; set; }
        public string FixResultMessage { get; set; }
        public string RollbackId { get; set; }
        public DateTime DetectedAt { get; set; }
        public DateTime? FixedAt { get; set; }
        public bool RequiresRestart { get; set; }

        [JsonIgnore]
        public bool Selected { get; set; }

        [JsonIgnore]
        public Func<CancellationToken, FixOutcome> FixAction { get; set; }

        [JsonIgnore]
        public bool CanAutoFix
        {
            get { return FixAction != null && Status != FaultStatus.Fixed; }
        }

        [JsonIgnore]
        public bool IsSafeAutoFix
        {
            get { return CanAutoFix && Safety == FixSafety.SafeAuto; }
        }
    }

    public sealed class RuntimeIncident {
        public string Id { get; set; }
        public DateTime FirstSeen { get; set; }
        public DateTime LastSeen { get; set; }
        public string Source { get; set; }
        public string ExceptionType { get; set; }
        public string Message { get; set; }
        public string StackTrace { get; set; }
        public string Fingerprint { get; set; }
        public string Diagnosis { get; set; }
        public bool AutoHealed { get; set; }
        public string RemediationSummary { get; set; }
        public int OccurrenceCount { get; set; }
    }

    public sealed class DiagnosticProgress {
        public int CurrentStep { get; set; }
        public int TotalSteps { get; set; }
        public string CurrentProbe { get; set; }
        public string StatusMessage { get; set; }
    }

    public sealed class DiagnosticReport {
        public DateTime GeneratedAt { get; set; }
        public string OptimizerVersion { get; set; }
        public string OsDetails { get; set; }
        public string PlatformFamily { get; set; }
        public bool FastMode { get; set; }
        public bool DryRun { get; set; }
        public int WorkerCount { get; set; }
        public int HealthScore { get; set; }
        public long ScanDurationMs { get; set; }
        public int CriticalCount { get; set; }
        public int WarningCount { get; set; }
        public int InfoCount { get; set; }
        public int FixedCount { get; set; }
        public List<ProbeExecutionSummary> ProbeTimings { get; set; } = new List<ProbeExecutionSummary>();
        public List<FaultFinding> Findings { get; set; } = new List<FaultFinding>();
        public List<RuntimeIncident> RuntimeIncidents { get; set; } = new List<RuntimeIncident>();
    }

    public sealed class DiagnosticReportDiff {
        public int ScoreDelta { get; set; }
        public List<FaultFinding> NewFindings { get; set; } = new List<FaultFinding>();
        public List<FaultFinding> ResolvedFindings { get; set; } = new List<FaultFinding>();
        public int NewCriticalCount { get; set; }
    }

    public sealed class DefinitiveRepairResult {
        public bool DryRun { get; set; }
        public int BeforeScore { get; set; }
        public int AfterScore { get; set; }
        public int ScoreDelta { get; set; }
        public int InitialFaultCount { get; set; }
        public int RepairedCount { get; set; }
        public int FailedFixCount { get; set; }
        public int VerifiedResolvedCount { get; set; }
        public int RemainingFaultCount { get; set; }
        public bool RequiresRestart { get; set; }
        public long TotalDurationMs { get; set; }
        public DiagnosticReport FinalReport { get; set; }
        public DiagnosticReportDiff VerificationDiff { get; set; }
        public List<string> ActionLog { get; set; } = new List<string>();
    }

    public sealed class RollbackActionRecord {
        /// <summary>Supported: "RegistryValue", "File", "ServiceState", "Sysctl", "Command"</summary>
        public string ActionType { get; set; }
        public string Hive { get; set; }
        public string SubKey { get; set; }
        public string ValueName { get; set; }
        public bool ValueExisted { get; set; }
        public string ValueKind { get; set; }
        public string SerializedValue { get; set; }
        public string OriginalFilePath { get; set; }
        public string BackupFilePath { get; set; }
        public string ServiceName { get; set; }
        public string PreviousServiceStartMode { get; set; }
        public bool PreviousServiceRunning { get; set; }
        public string SysctlKey { get; set; }
        public string PreviousSysctlValue { get; set; }
        public string RevertCommand { get; set; }
    }

    public sealed class RollbackSnapshot {
        public string Id { get; set; }
        public DateTime CreatedAt { get; set; }
        public string PlatformFamily { get; set; }
        public string RuleId { get; set; }
        public string Description { get; set; }
        public bool Restored { get; set; }
        public List<RollbackActionRecord> Records { get; set; } = new List<RollbackActionRecord>();
    }
}
