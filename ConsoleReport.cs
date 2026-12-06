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
            _ => Paint("SAFE    ", "32"),
        };

        output.WriteLine(Bold($"PqcScan {Cli.Version}"));
        output.WriteLine(Dim($"Scanned {result.Root} ({result.CSharpFiles} C# files, {result.JsonFiles} JSON files)"));
        output.WriteLine();

        var vulnerable = result.Findings.Where(f => f.Family.Status == QuantumStatus.Vulnerable).ToList();
        var safe = result.Findings.Where(f => f.Family.Status != QuantumStatus.Vulnerable).ToList();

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
                    string what = $"{f.AssetName} · {f.Function}".PadRight(30);
                    output.WriteLine($"    {where}{SeverityLabel(f.Severity)}  {f.Family.RuleId}  {what} {Dim(f.Snippet)}");
                }
            }
            output.WriteLine();
        }

        Section("Quantum-vulnerable cryptography", vulnerable);
        Section("Quantum-safe and hybrid (inventory)", safe);

        output.WriteLine(Bold("Summary"));
        int critical = vulnerable.Count(f => f.Severity == Severity.Critical);
        int high = vulnerable.Count(f => f.Severity == Severity.High);
        output.WriteLine($"  {SeverityLabel(Severity.Critical)}  {critical,4}   key agreement / encryption: harvest-now-decrypt-later applies today");
        output.WriteLine($"  {SeverityLabel(Severity.High)}  {high,4}   signatures: deprecated after 2030, disallowed after 2035 (NIST IR 8547)");
        output.WriteLine($"  {SeverityLabel(Severity.Info)}  {safe.Count,4}   already quantum-safe or hybrid");

        if (result.Findings.Count > 0)
        {
            var byAsset = result.Findings
                .GroupBy(f => f.AssetName)
                .OrderByDescending(g => g.Count()).ThenBy(g => g.Key)
                .Select(g => $"{g.Key} ×{g.Count()}");
            output.WriteLine($"  By algorithm: {string.Join(", ", byAsset)}");
        }
        output.WriteLine();

        if (vulnerable.Count > 0)
        {
            output.WriteLine(Bold("What to do"));
            foreach (var rule in vulnerable.GroupBy(f => f.Family.RuleId).OrderBy(g => g.Key))
            {
                var families = rule.Select(f => f.Family).Distinct().ToList();
                string names = string.Join("/", families.Select(f => f.Title));
                output.WriteLine($"  {rule.Key}  {names.PadRight(14)} → {families[0].Recommendation}");
            }
            output.WriteLine();
        }
    }
}
