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
        SecurityAndPermissions = 7,
        PackagesAndUpdates = 8,
        ResourcePressure = 9
    }

    public enum FaultStatus {
        Detected = 0,
        Fixing = 1,
        Fixed = 2,
        Failed = 3,
        Ignored = 4
    }

    public enum FixSafety {
        SafeAuto = 0,
        Moderate = 1,
        ManualGuided = 2
    }

    public sealed class DiagnosticScanOptions {
        public int MaxConcurrency { get; set; }
        public bool IncludeHeavyProbes { get; set; }
        public HashSet<FaultCategory> CategoriesFilter { get; set; }

        public static DiagnosticScanOptions CreateDefault()
        {
            return new DiagnosticScanOptions
            {
                MaxConcurrency = Math.Max(2, Math.Min(Environment.ProcessorCount, 8)),
                IncludeHeavyProbes = true
            };
        }
    }

    public sealed class ProbeExecutionSummary {
        public string ProbeId { get; set; }
        public string Name { get; set; }
        public long DurationMs { get; set; }
        public bool Executed { get; set; }
        public string SkippedReason { get; set; }
        public int FindingsCount { get; set; }
        public bool Failed { get; set; }
        public string ErrorMessage { get; set; }
    }

    public sealed class FixOutcome {
        public bool Succeeded { get; set; }
        public string Summary { get; set; }
        public string RollbackId { get; set; }
        public bool RequiresRestart { get; set; }
        public bool IsDryRun { get; set; }

        public static FixOutcome Ok(string summary, string rollbackId = null, bool requiresRestart = false, bool isDryRun = false)
        {
            return new FixOutcome
            {
                Succeeded = true,
                Summary = summary ?? string.Empty,
                RollbackId = rollbackId,
                RequiresRestart = requiresRestart,
                IsDryRun = isDryRun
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
        public string PlatformScope { get; set; }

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
        public string PlatformArchitecture { get; set; }
        public int ParallelWorkers { get; set; }
        public int ExecutedProbesCount { get; set; }
        public int SkippedProbesCount { get; set; }
        public int HealthScore { get; set; }
        public long ScanDurationMs { get; set; }
        public int CriticalCount { get; set; }
        public int WarningCount { get; set; }
        public int InfoCount { get; set; }
        public int FixedCount { get; set; }
        public List<FaultFinding> Findings { get; set; } = new List<FaultFinding>();
        public List<ProbeExecutionSummary> ProbeTelemetry { get; set; } = new List<ProbeExecutionSummary>();
        public List<RuntimeIncident> RuntimeIncidents { get; set; } = new List<RuntimeIncident>();
    }

    public sealed class RollbackActionRecord {
        public string ActionType { get; set; } // "RegistryValue", "File", "ServiceState", "Sysctl", "Command"
        public string Hive { get; set; } // "HKLM", "HKCU"
        public string SubKey { get; set; }
        public string ValueName { get; set; }
        public bool ValueExisted { get; set; }
        public string ValueKind { get; set; }
        public string SerializedValue { get; set; }
        public string OriginalFilePath { get; set; }
        public string BackupFilePath { get; set; }
        public string ServiceName { get; set; }
        public string PreviousState { get; set; }
        public string SysctlKey { get; set; }
        public string SysctlPreviousValue { get; set; }
        public string RevertCommand { get; set; }
    }

    public sealed class RollbackSnapshot {
        public string Id { get; set; }
        public DateTime CreatedAt { get; set; }
        public string RuleId { get; set; }
        public string Description { get; set; }
        public string PlatformFamily { get; set; }
        public bool Restored { get; set; }
        public List<RollbackActionRecord> Records { get; set; } = new List<RollbackActionRecord>();
    }
}
