return PqcScan.Cli.Run(args);

namespace PqcScan
{
    public static class Cli
    {
        public const string Version = "0.1.0";

        private const string Help = """
            pqcscan - find quantum-vulnerable cryptography in .NET code

            Usage:
              pqcscan [path] [options]

            Arguments:
              path                      Folder or file to scan (default: current folder)

            Options:
              --cbom <file>             Also write a CycloneDX 1.6 CBOM (JSON) to <file>
              --fail-on <level>         Exit with code 1 if findings reach this level: none (default), high, critical
              --exclude <dir>           Skip folders with this name (repeatable). bin, obj, .git, node_modules are always skipped
              --no-color                Plain output
              --version                 Print the version
              -h, --help                Show this help

            Exit codes:
              0  scan finished, nothing at or above --fail-on
              1  findings at or above --fail-on
              2  bad arguments or the scan failed
            """;

        public static int Run(string[] args)
        {
            string path = ".";
            string? cbomPath = null;
            Severity? failOn = null;
            bool color = !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null;
            var exclude = new List<string>();

            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                string? Next() => i + 1 < args.Length ? args[++i] : null;

                switch (arg)
                {
                    case "-h" or "--help":
                        Console.WriteLine(Help);
                        return 0;
                    case "--version":
                        Console.WriteLine(Version);
                        return 0;
                    case "--no-color":
                        color = false;
                        break;
                    case "--cbom":
                        cbomPath = Next();
                        if (cbomPath is null) return Fail("--cbom needs a file name");
                        break;
                    case "--exclude":
                        string? dir = Next();
                        if (dir is null) return Fail("--exclude needs a folder name");
                        exclude.Add(dir);
                        break;
                    case "--fail-on":
                        switch (Next()?.ToLowerInvariant())
                        {
                            case "none": failOn = null; break;
                            case "high": failOn = Severity.High; break;
                            case "critical": failOn = Severity.Critical; break;
                            default: return Fail("--fail-on must be none, high or critical");
                        }
                        break;
                    default:
                        if (arg.StartsWith('-')) return Fail($"Unknown option {arg}");
                        path = arg;
                        break;
                }
            }

            ScanResult result;
            try
            {
                result = new Scanner(new ScanOptions(path, exclude)).Scan();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Fail(ex.Message);
            }

            ConsoleReport.Write(result, Console.Out, color);

            if (cbomPath is not null)
            {
                File.WriteAllText(cbomPath, CbomWriter.Create(result));
                Console.WriteLine($"CBOM written to {cbomPath} (CycloneDX 1.6)");
            }

            bool failed = failOn is Severity level && result.Findings.Any(f => f.Severity >= level);
            return failed ? 1 : 0;
        }

        private static int Fail(string message)
        {
            Console.Error.WriteLine($"pqcscan: {message}");
            Console.Error.WriteLine("Run 'pqcscan --help' for usage.");
            return 2;
        }
    }
}
