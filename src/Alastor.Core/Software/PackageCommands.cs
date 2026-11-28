namespace Alastor.Core.Software;

/// <summary>A program and its literal arguments.</summary>
public sealed record PackageCommand(string FileName, IReadOnlyList<string> Args);

/// <summary>
/// The one place that knows how each package manager upgrades, removes and simulates a single package. The agent
/// runs <see cref="Run"/> and <see cref="Simulate"/>; the dashboard shows <see cref="Display"/>, so the command an
/// operator copies is the command the one-click button runs.
/// </summary>
public static class PackageCommands
{
    // Wait for a running apt (the daily timer, an admin) instead of failing on its lock, and keep locally changed config files.
    private static readonly string[] AptLock = ["-o", "DPkg::Lock::Timeout=300"];
    private static readonly string[] AptKeepConfig = ["-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"];

    public static PackageCommand? Run(string manager, string op, string package) => (manager, op) switch
    {
        ("apt", PackageOps.Upgrade) => new("apt-get", ["install", "-y", "-q", "--only-upgrade", .. AptLock, .. AptKeepConfig, package]),
        // -y never answers apt's "Yes, do as I say!" prompt for essential packages, so apt refuses those by itself too.
        ("apt", PackageOps.Remove) => new("apt-get", ["remove", "-y", "-q", .. AptLock, package]),
        ("dnf", PackageOps.Upgrade) => new("dnf", ["-y", "-q", "upgrade", package]),
        ("dnf", PackageOps.Remove) => new("dnf", ["-y", "-q", "remove", package]),
        ("apk", PackageOps.Upgrade) => new("apk", ["upgrade", "-q", package]),
        ("apk", PackageOps.Remove) => new("apk", ["del", "-q", package]),
        _ => null,
    };

    /// <summary>A dry run that changes nothing and needs no lock.</summary>
    public static PackageCommand? Simulate(string manager, string op, string package) => (manager, op) switch
    {
        ("apt", PackageOps.Upgrade) => new("apt-get", ["-s", "-o", "Debug::NoLocking=1", "install", "--only-upgrade", package]),
        ("apt", PackageOps.Remove) => new("apt-get", ["-s", "-o", "Debug::NoLocking=1", "remove", package]),
        ("dnf", PackageOps.Upgrade) => new("dnf", ["--assumeno", "upgrade", package]),
        ("dnf", PackageOps.Remove) => new("dnf", ["--assumeno", "remove", package]),
        ("apk", PackageOps.Upgrade) => new("apk", ["upgrade", "--simulate", package]),
        ("apk", PackageOps.Remove) => new("apk", ["del", "--simulate", package]),
        _ => null,
    };

    // ---- every pending update at once ("Upgrade all") ----

    /// <summary>Refreshes the package lists first. dnf refreshes its metadata itself (the simulation passes <c>--refresh</c>).</summary>
    public static PackageCommand? Refresh(string manager) => manager switch
    {
        "apt" => new("apt-get", ["update", "-q", .. AptLock]),
        "apk" => new("apk", ["update", "-q"]),
        _ => null,
    };

    /// <summary>A dry run of the full upgrade: what it would install, upgrade and remove. Changes nothing.</summary>
    public static PackageCommand? SimulateUpgradeAll(string manager) => manager switch
    {
        "apt" => new("apt-get", ["-s", "-o", "Debug::NoLocking=1", "full-upgrade"]),
        "dnf" => new("dnf", ["--assumeno", "--refresh", "upgrade"]),
        "apk" => new("apk", ["upgrade", "--simulate"]),
        _ => null,
    };

    /// <summary>Installs every pending update, including ones that need new or removed dependencies (apt full-upgrade).</summary>
    public static PackageCommand? UpgradeAll(string manager) => manager switch
    {
        "apt" => new("apt-get", ["full-upgrade", "-y", "-q", .. AptLock, .. AptKeepConfig]),
        "dnf" => new("dnf", ["-y", "-q", "upgrade"]),
        "apk" => new("apk", ["upgrade", "-q"]),
        _ => null,
    };

    /// <summary>Removes packages that were only installed as dependencies and nothing needs any more. apk does this by itself.</summary>
    public static PackageCommand? Autoremove(string manager) => manager switch
    {
        "apt" => new("apt-get", ["autoremove", "-y", "-q", .. AptLock]),
        "dnf" => new("dnf", ["-y", "-q", "autoremove"]),
        _ => null,
    };

    public static PackageCommand? SimulateAutoremove(string manager) => manager switch
    {
        "apt" => new("apt-get", ["-s", "-o", "Debug::NoLocking=1", "autoremove"]),
        "dnf" => new("dnf", ["--assumeno", "autoremove"]),
        _ => null,
    };

    /// <summary>The full upgrade as an operator would type it.</summary>
    public static string? DisplayUpgradeAll(string manager, bool autoremove) => manager switch
    {
        "apt" => "sudo apt-get update && sudo apt-get full-upgrade" + (autoremove ? " && sudo apt-get autoremove" : ""),
        "dnf" => "sudo dnf upgrade --refresh" + (autoremove ? " && sudo dnf autoremove" : ""),
        "apk" => "sudo apk update && sudo apk upgrade",
        _ => null,
    };

    /// <summary>The dry-run plan of any of the commands above, in the manager's own output format.</summary>
    public static List<PlannedPackage> ParsePlan(string manager, string output) => manager switch
    {
        "apt" => SoftwareParsers.ParseAptPlan(output),
        "dnf" => SoftwareParsers.ParseDnfPlan(output),
        _ => SoftwareParsers.ParseApkPlan(output),
    };

    /// <summary>The command to run by hand, with a note after <c>#</c> that the dashboard's copy button leaves out.</summary>
    public static string? Display(string manager, string op, string package) => (manager, op) switch
    {
        ("apt", PackageOps.Upgrade) => $"sudo apt-get update && sudo apt-get install --only-upgrade {package}",
        ("apt", PackageOps.Remove) => $"sudo apt-get remove {package}  # keeps its config files; apt-get purge deletes them too",
        ("dnf", PackageOps.Upgrade) => $"sudo dnf upgrade {package}",
        ("dnf", PackageOps.Remove) => $"sudo dnf remove {package}  # also removes dependencies nothing else needs",
        ("apk", PackageOps.Upgrade) => $"sudo apk update && sudo apk upgrade {package}",
        ("apk", PackageOps.Remove) => $"sudo apk del {package}  # only works for packages in /etc/apk/world",
        _ => null,
    };
}
