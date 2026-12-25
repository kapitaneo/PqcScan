PqcScan.Cli.UseUtf8WhenRedirected();
return PqcScan.Cli.Run(args);

namespace PqcScan
{
    public static class Cli
    {
        /// <summary>
        /// Output redirected to a file, a pipe or a CI log is written as UTF-8 without a byte order mark. Left to .NET it
        /// would use the console's code page, on Windows usually an OEM one (437, 866, ...) that has no ↳ or →, turns ×
        /// into x, and loses paths in other scripts. Console.OutputEncoding is not set: that would also change the code
        /// page of the console the shell runs in. Output shown in the console itself is already Unicode.
        /// </summary>
        public static void UseUtf8WhenRedirected()
        {
            var utf8 = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            if (Console.IsOutputRedirected)
                Console.SetOut(new StreamWriter(Console.OpenStandardOutput(), utf8) { AutoFlush = true });
            if (Console.IsErrorRedirected)
                Console.SetError(new StreamWriter(Console.OpenStandardError(), utf8) { AutoFlush = true });
        }

        /// <summary>
        /// The version set by &lt;Version&gt; in PqcScan.csproj, the only place it is set. The SDK writes it to the
        /// informational version with "+&lt;commit&gt;" appended, which is not printed.
        /// </summary>
        public static string Version { get; } = ReadVersion();

        private static string ReadVersion()
        {
            var assembly = typeof(Cli).Assembly;
            string? version = System.Reflection.CustomAttributeExtensions
                .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(assembly)?.InformationalVersion;
            if (string.IsNullOrEmpty(version)) return assembly.GetName().Version?.ToString(3) ?? "0.0.0";
            int commit = version.IndexOf('+');
            return commit < 0 ? version : version[..commit];
        }

        private const string Help = """
            pqcscan - find quantum-vulnerable cryptography in .NET code

            Usage:
              pqcscan [path] [options]

            Arguments:
              path                      Folder or file to scan (default: current folder)

            Options:
              --profile <name>          nist (default): quantum-vulnerable cryptography (NIST IR 8547)
                                        cnsa2: also what CNSA 2.0 does not allow (curves, parameter sets, AES/SHA sizes)
              --cbom <file>             Also write a CycloneDX 1.6 CBOM (JSON) to <file>
              --sarif <file>            Also write SARIF 2.1.0 to <file> for GitHub code scanning (Critical, High, Medium)
              --fail-on <level>         Exit with code 1 if findings reach this level: none (default), medium, high, critical
              --openssl <version>       OpenSSL version nginx runs on (3.0 to 3.6, 4.0, 4.1; also with a patch number, 3.5.7):
                                        use its default TLS groups where the configuration sets none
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
            string? sarifPath = null;
            Severity? failOn = null;
            Profile profile = Profile.Nist;
            bool color = !Console.IsOutputRedirected && Environment.GetEnvironmentVariable("NO_COLOR") is null;
            OpenSslRelease? openSsl = null;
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
                    case "--sarif":
                        sarifPath = Next();
                        if (sarifPath is null) return Fail("--sarif needs a file name");
                        break;
                    case "--openssl":
                        openSsl = Next() is { } version ? OpenSslRelease.Parse(version) : null;
                        if (openSsl is null) return Fail("--openssl must be one of " +
                            $"{string.Join(", ", Catalog.OpenSslVersions.Select(v => v.Name))}, with or without a patch number (3.5.7)");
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
                            case "medium": failOn = Severity.Medium; break;
                            case "high": failOn = Severity.High; break;
                            case "critical": failOn = Severity.Critical; break;
                            default: return Fail("--fail-on must be none, medium, high or critical");
                        }
                        break;
                    case "--profile":
                        switch (Next()?.ToLowerInvariant())
                        {
                            case "nist": profile = Profile.Nist; break;
                            case "cnsa2": profile = Profile.Cnsa2; break;
                            default: return Fail("--profile must be nist or cnsa2");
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
                result = new Scanner(new ScanOptions(path, exclude, profile, openSsl)).Scan();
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

            if (sarifPath is not null)
            {
                File.WriteAllText(sarifPath, SarifWriter.Create(result));
                Console.WriteLine($"SARIF written to {sarifPath} (SARIF 2.1.0)");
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
