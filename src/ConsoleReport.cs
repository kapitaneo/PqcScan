namespace PqcScan;

/// <summary>Human-readable report: findings grouped by file, then a summary and what to do.</summary>
public static class ConsoleReport
{
    public static void Write(ScanResult result, TextWriter output, bool color)
    {
        string Paint(string text, string code) => color ? $"\u001b[{code}m{text}\u001b[0m" : text;
        string Bold(string text) => Paint(text, "1");
        string Dim(string text) => Paint(text, "2");

        string SeverityLabel(Severity s) => s switch
        {
            Severity.Critical => Paint("CRITICAL", "1;31"),
            Severity.High => Paint("HIGH    ", "33"),
            Severity.Medium => Paint("MEDIUM  ", "36"),
            _ => Paint("SAFE    ", "32"),
        };
        string unknownLabel = Paint("UNKNOWN ", "35");

        bool cnsa2 = result.Profile == Profile.Cnsa2;

        output.WriteLine(Bold($"PqcScan {Cli.Version}"));
        string profile = cnsa2 ? " · profile cnsa2 (CNSA 2.0)" : "";
        static string Files(int count, string kind) => $"{count} {kind} file{(count == 1 ? "" : "s")}";
        string scripts = result.ScriptFiles > 0 ? $", {Files(result.ScriptFiles, "script")}" : "";
        string certificates = result.CertificateFiles > 0 ? $", {Files(result.CertificateFiles, "certificate/key")}" : "";
        string nginx = result.NginxFiles > 0 ? $", {Files(result.NginxFiles, "nginx config")}" : "";
        output.WriteLine(Dim($"Scanned {result.Root} ({Files(result.CSharpFiles, "C#")}, {Files(result.JsonFiles, "JSON")}{scripts}{certificates}{nginx}){profile}"));
        output.WriteLine();

        // Critical/High are quantum-vulnerable, Info is the quantum-safe inventory; Medium sits in between.
        // What the scanned files do not decide is none of these.
        var undetermined = result.Findings.Where(f => f.Undetermined).ToList();
        var determined = result.Findings.Where(f => !f.Undetermined).ToList();
        var vulnerable = determined.Where(f => f.Severity >= Severity.High).ToList();
        var medium = determined.Where(f => f.Severity == Severity.Medium).ToList();
        var safe = determined.Where(f => f.Severity == Severity.Info).ToList();

        void Section(string title, IReadOnlyList<Finding> items)
        {
            output.WriteLine(Bold(title));
            if (items.Count == 0)
            {
                output.WriteLine(Dim("  none found"));
                output.WriteLine();
                return;
            }

            foreach (var group in items.GroupBy(f => f.File))
            {
                output.WriteLine($"  {group.Key}");
                foreach (var f in group)
                {
                    string where = $"{f.Line}:{f.Column}".PadRight(8);
                    string what = $"{f.AssetName} · {f.What}".PadRight(30);
                    output.WriteLine($"    {where}{(f.Undetermined ? unknownLabel : SeverityLabel(f.Severity))}  {f.RuleId}  {what} {Dim(f.Snippet)}");
                    foreach (string note in f.Notes)
                    {
                        output.WriteLine($"{new string(' ', 22)}{Dim("↳ " + note)}");
                    }
                }
            }
            output.WriteLine();
        }

        Section("Quantum-vulnerable cryptography", vulnerable);
        if (medium.Count > 0 || cnsa2)
        {
            Section(cnsa2 ? "Not CNSA 2.0 compliant (not quantum-vulnerable)" : "Blocks the PQC migration (not quantum-vulnerable)", medium);
        }
        if (undetermined.Count > 0) Section("Not decided by the scanned files (check the server)", undetermined);
        Section("Quantum-safe and hybrid (inventory)", safe);

        output.WriteLine(Bold("Summary"));
        int critical = vulnerable.Count(f => f.Severity == Severity.Critical);
        int high = vulnerable.Count(f => f.Severity == Severity.High);
        output.WriteLine($"  {SeverityLabel(Severity.Critical)}  {critical,4}   key agreement / encryption: harvest-now-decrypt-later applies today");
        output.WriteLine($"  {SeverityLabel(Severity.High)}  {high,4}   signatures: deprecated after 2030, disallowed after 2035 (NIST IR 8547)");
        if (medium.Count > 0 || cnsa2)
        {
            string meaning = cnsa2 ? "not CNSA 2.0 compliant, but not quantum-vulnerable" : "not quantum-vulnerable, but blocks the PQC migration";
            output.WriteLine($"  {SeverityLabel(Severity.Medium)}  {medium.Count,4}   {meaning}");
        }
        if (undetermined.Count > 0) output.WriteLine($"  {unknownLabel}  {undetermined.Count,4}   not decided by the scanned files; medium for --fail-on");
        output.WriteLine($"  {SeverityLabel(Severity.Info)}  {safe.Count,4}   already quantum-safe or hybrid");

        if (result.Findings.Count > 0)
        {
            output.WriteLine($"  By algorithm: {CountByAsset(result.Findings)}");
        }
        output.WriteLine();

        if (cnsa2)
        {
            output.WriteLine(Bold("CNSA 2.0 readiness"));
            foreach (var (category, requirement) in Catalog.Cnsa2Readiness)
            {
                var items = result.Findings.Where(f => Profiles.Cnsa2Category(f) == category).ToList();
                var missing = items.Where(f => f.Severity >= Severity.Medium).ToList();
                string status = items.Count == 0 ? Dim("none found")
                    : missing.Count > 0 ? $"{Paint("not ready", "31")}  {CountByAsset(missing)}"
                    : $"{Paint("ready    ", "32")}  {CountByAsset(items)}";
                output.WriteLine($"  {category,-18} {requirement,-34} {status}");
            }
            output.WriteLine(Dim($"  {Catalog.Cnsa2Deadline}"));
            output.WriteLine();
        }

        var actionable = result.Findings.Where(f => f.Severity >= Severity.Medium).ToList();
        if (actionable.Count > 0)
        {
            output.WriteLine(Bold("What to do"));
            foreach (var rule in actionable.GroupBy(f => f.RuleId).OrderBy(g => g.Key))
            {
                var (title, advice) = Profiles.Describe(rule.Key, rule.Select(f => f.Family).Distinct().ToList(), result.Profile);
                output.WriteLine($"  {rule.Key}  {title.PadRight(14)} → {advice}");
            }
            output.WriteLine();
        }
    }

    private static string CountByAsset(IEnumerable<Finding> findings) => string.Join(", ", findings
        .GroupBy(f => f.AssetName)
        .OrderByDescending(g => g.Count()).ThenBy(g => g.Key)
        .Select(g => $"{g.Key} ×{g.Count()}"));
}
