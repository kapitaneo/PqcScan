using System.IO.Enumeration;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace PqcScan;

/// <summary>
/// Scans C# sources with Roslyn and JSON config with regexes; certificate and key files go to CertificateScanner,
/// signing and build scripts to ScriptScanner, nginx configuration to NginxConfigScanner.
/// All C# files go into one compilation referencing the running .NET runtime, so calls into
/// System.Security.Cryptography resolve semantically. Third-party APIs (IdentityModel,
/// BouncyCastle, NSec) are not referenced and are matched by name instead.
/// Detection does not depend on the profile; Profiles.Apply adjusts the findings afterwards.
/// </summary>
public sealed class Scanner(ScanOptions options)
{
    private static readonly string[] DefaultExcludedDirs = ["bin", "obj", ".git", ".vs", ".idea", "node_modules", "packages", "TestResults"];
    private static readonly string[] ExcludedJsonFiles = ["package-lock.json", "packages.lock.json"];

    // The SDK adds these as implicit global usings; without them many symbols in SDK-style projects would not resolve.
    private const string ImplicitUsings = """
        global using System;
        global using System.Collections.Generic;
        global using System.IO;
        global using System.Linq;
        global using System.Net.Http;
        global using System.Threading;
        global using System.Threading.Tasks;
        """;

    public ScanResult Scan()
    {
        string root = Path.GetFullPath(options.Path);
        var files = EnumerateFiles(root).ToList();
        var csFiles = files.Where(f => f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)).ToList();
        var jsonFiles = files.Where(IsScannableJson).ToList();

        var certificateFiles = files.Where(CertificateScanner.IsCertificateOrKeyFile).ToList();
        var scriptFiles = files.Where(ScriptScanner.IsScriptFile).ToList();

        var findings = new List<Finding>();
        findings.AddRange(ScanCSharp(root, csFiles));
        findings.AddRange(ScanJson(root, jsonFiles));
        findings.AddRange(CertificateScanner.Scan(certificateFiles, file => Relative(root, file)));
        findings.AddRange(ScriptScanner.Scan(scriptFiles, file => Relative(root, file)));
        var nginx = NginxConfigScanner.Scan(root, files.Where(NginxConfigScanner.IsConfigFile).ToList(), file => Relative(root, file), options.OpenSsl);
        findings.AddRange(nginx.Findings);

        var ordered = Profiles.Apply(findings, options.Profile)
            .DistinctBy(f => (f.File, f.Line, f.Family.Key, f.Parameter, f.Function, f.Symbol, f.RuleId, Endpoints: string.Join(',', f.Endpoints.Select(e => e.Name))))
            .OrderBy(f => f.File, StringComparer.Ordinal).ThenBy(f => f.Line).ThenBy(f => f.Column)
            .ToList();

        return new ScanResult(root, csFiles.Count, jsonFiles.Count, ordered, options.Profile, certificateFiles.Count, scriptFiles.Count, nginx.Files);
    }

    // ---------------- files ----------------

    private IEnumerable<string> EnumerateFiles(string root)
    {
        if (File.Exists(root))
        {
            yield return root;
            yield break;
        }

        if (!Directory.Exists(root))
            throw new DirectoryNotFoundException($"Path not found: {root}");

        var excluded = DefaultExcludedDirs.Concat(options.Exclude).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Hidden files are scanned: on Linux and macOS every dot-folder counts as hidden, e.g. .github/workflows.
        // Excluded folders are not entered at all, as .git can hold very many files.
        var enumeration = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.System,
        };
        var files = new FileSystemEnumerable<string>(root, (ref FileSystemEntry entry) => entry.ToFullPath(), enumeration)
        {
            ShouldIncludePredicate = (ref FileSystemEntry entry) => !entry.IsDirectory,
            ShouldRecursePredicate = (ref FileSystemEntry entry) => !excluded.Contains(entry.FileName.ToString()),
        };
        foreach (string file in files) yield return file;
    }

    private static bool IsScannableJson(string file)
    {
        string name = Path.GetFileName(file);
        return name.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
               && !name.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase)
               && !name.EndsWith(".runtimeconfig.json", StringComparison.OrdinalIgnoreCase)
               && !ExcludedJsonFiles.Contains(name, StringComparer.OrdinalIgnoreCase);
    }

    private static string Relative(string root, string file)
    {
        string baseDir = File.Exists(root) ? Path.GetDirectoryName(root)! : root;
        return Path.GetRelativePath(baseDir, file).Replace('\\', '/');
    }

    // ---------------- JSON ----------------

    private static IEnumerable<Finding> ScanJson(string root, IEnumerable<string> files)
    {
        foreach (string file in files)
        {
            string[] lines;
            try { lines = File.ReadAllLines(file); }
            catch (IOException) { continue; }

            for (int i = 0; i < lines.Length; i++)
            {
                foreach (System.Text.RegularExpressions.Match m in Catalog.JsonAlgRegex().Matches(lines[i]))
                {
                    string alg = m.Groups["alg"].Value;
                    var (family, function) = Catalog.JoseAlgs[alg];
                    yield return new Finding(family, alg, function, Catalog.SeverityFor(family, function),
                        Relative(root, file), i + 1, m.Index + 1, "JSON value", Trim(lines[i]))
                    {
                        EndLine = i + 1,
                        EndColumn = m.Index + m.Length + 1,
                    };
                }

                foreach (System.Text.RegularExpressions.Match m in Catalog.JsonSshKeyTypeRegex.Matches(lines[i]))
                {
                    string type = m.Groups["type"].Value;
                    yield return new Finding(Catalog.Ssh, type, "sign", SshSeverity(type),
                        Relative(root, file), i + 1, m.Index + 1, "JSON value", Trim(lines[i]))
                    {
                        EndLine = i + 1,
                        EndColumn = m.Index + m.Length + 1,
                    };
                }
            }

            // PQC030: Kestrel SslProtocols, read as JSON (a separate pass: it needs the property path).
            byte[] bytes;
            try { bytes = File.ReadAllBytes(file); }
            catch (IOException) { continue; }
            foreach (var finding in TlsConfigScanner.Scan(Relative(root, file), bytes))
            {
                yield return finding;
            }
        }
    }

    // ---------------- C# ----------------

    private static IEnumerable<Finding> ScanCSharp(string root, IReadOnlyList<string> files)
    {
        if (files.Count == 0) return [];

        var parseOptions = new CSharpParseOptions(LanguageVersion.Preview);
        var trees = new List<SyntaxTree> { CSharpSyntaxTree.ParseText(ImplicitUsings, parseOptions, path: "<implicit-usings>") };
        foreach (string file in files)
        {
            string text;
            try { text = File.ReadAllText(file); }
            catch (IOException) { continue; }
            trees.Add(CSharpSyntaxTree.ParseText(text, parseOptions, path: file));
        }

        var compilation = CSharpCompilation.Create(
            "PqcScanTarget",
            trees,
            RuntimeReferences(),
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));

        var findings = new List<Finding>();
        foreach (var tree in trees.Skip(1))
        {
            var model = compilation.GetSemanticModel(tree, ignoreAccessibility: true);
            var visitor = new CryptoVisitor(model, Relative(root, tree.FilePath), findings);
            visitor.Visit(tree.GetRoot());
        }
        return findings;
    }

    /// <summary>
    /// Every assembly of the runtime this tool runs on (.NET 10: includes MLKem, MLDsa, SlhDsa), plus the
    /// ASP.NET Core shared framework when it is installed next to it: Data Protection, Kestrel and
    /// System.Security.Cryptography.Pkcs (SignedCms) ship only there. Without it those APIs fall back
    /// to name matching, with the same findings.
    /// </summary>
    private static IEnumerable<MetadataReference> RuntimeReferences() =>
        ReferencePaths.Value.Select(p => MetadataReference.CreateFromFile(p));

    internal static readonly Lazy<IReadOnlyList<string>> ReferencePaths = new(() =>
    {
        string tpa = (string?)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") ?? "";
        var paths = tpa.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Where(p => p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase) // a test host can list System.Private.CoreLib twice
            .ToList();
        var names = paths.Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        paths.AddRange(AspNetCoreAssemblies().Where(p => names.Add(Path.GetFileName(p))));
        return paths;
    });

    /// <summary>shared/Microsoft.AspNetCore.App/&lt;version&gt; next to shared/Microsoft.NETCore.App/&lt;version&gt;.</summary>
    private static IEnumerable<string> AspNetCoreAssemblies()
    {
        string? runtimeDir = Path.GetDirectoryName(typeof(object).Assembly.Location);
        if (runtimeDir is null) return [];
        var runtime = new DirectoryInfo(runtimeDir);
        var aspNetCore = new DirectoryInfo(Path.Combine(runtime.Parent?.Parent?.FullName ?? "", "Microsoft.AspNetCore.App"));
        if (!aspNetCore.Exists || !Version.TryParse(runtime.Name.Split('-')[0], out var runtimeVersion)) return [];

        // The same version as the runtime, else the newest one with the same major version.
        var match = aspNetCore.GetDirectories()
            .Select(d => (Dir: d, Version: Version.TryParse(d.Name.Split('-')[0], out var v) ? v : null))
            .Where(x => x.Version?.Major == runtimeVersion.Major)
            .OrderByDescending(x => x.Dir.Name == runtime.Name).ThenByDescending(x => x.Version)
            .Select(x => x.Dir)
            .FirstOrDefault();
        return match?.EnumerateFiles("*.dll").Select(f => f.FullName) ?? [];
    }

    /// <summary>PQC031 severity: that of the algorithm behind the key type, so ssh-dss is Critical like DSA.</summary>
    private static Severity SshSeverity(string keyType) => Catalog.SeverityFor(Catalog.SshKeyTypes[keyType].Family, "sign");

    internal static string Trim(string line)
    {
        line = line.Trim();
        return line.Length <= 100 ? line : line[..97] + "...";
    }

    // ---------------- the syntax walker ----------------

    private sealed class CryptoVisitor(SemanticModel model, string file, List<Finding> findings) : CSharpSyntaxWalker
    {
        private static readonly HashSet<string> IgnoredMethods = ["Dispose", "Clear", "GetType", "ToString", "Equals", "GetHashCode"];

        public override void VisitInvocationExpression(InvocationExpressionSyntax node)
        {
            var method = Resolve(node) as IMethodSymbol;

            // PQC020: Data Protection key ring encrypted with RSA. Semantic when the call resolves,
            // by method name when it does not (Azure package or ASP.NET Core not referenced).
            var calledName = node.Expression switch
            {
                MemberAccessExpressionSyntax access => access.Name,
                SimpleNameSyntax simple => simple,
                _ => null,
            };
            if (calledName is not null
                && Catalog.KeyRingProtection.TryGetValue(calledName.Identifier.ValueText, out var keyRing)
                && (method is null || IsInNamespace(method, Catalog.DataProtectionNamespace)))
            {
                Add(keyRing.Family, null, keyRing.Function, calledName,
                    $"IDataProtectionBuilder.{calledName.Identifier.ValueText}", keyRing.Rule.Id);
            }

            // PQC032: CMS signature verification (SignedCms.CheckSignature).
            if (calledName is not null && CmsOwner(method, node) is { } cmsOwner
                && Catalog.CmsCalls.TryGetValue($"{cmsOwner}.{calledName.Identifier.ValueText}", out string? cmsFunction))
            {
                Add(Catalog.Cms, null, cmsFunction, node, $"{cmsOwner}.{calledName.Identifier.ValueText}");
            }

            if (method is not null)
            {
                var owner = Match(method.ContainingType);
                if ((owner ?? Match(method.ReturnType)) is { } match && !IgnoredMethods.Contains(method.Name))
                {
                    var family = match.Family;
                    string function = owner is not null
                        ? Catalog.FunctionFor(family, method.Name)
                        : "other"; // e.g. X509Certificate2.GetRSAPrivateKey(): obtains a key
                    // Key size / parameter set: fixed by the type (SHA256), else from the arguments (RSA.Create(2048)),
                    // else from where the receiver was created (_rsa.SignData(...) where _rsa = RSA.Create(2048)),
                    // else from a KeySize set later on the variable this call initializes (rsa = RSA.Create(); rsa.KeySize = 1024).
                    string? parameter = match.Parameter
                        ?? ParameterFrom(model, family, node.ArgumentList, 0)
                        ?? (node.Expression is MemberAccessExpressionSyntax receiverAccess
                            ? ParameterFromVariable(model, family, receiverAccess.Expression, 0)
                            : null)
                        ?? KeySizeOfInitialized(family, node);
                    Add(family, parameter, function, node, $"{method.ContainingType.Name}.{method.Name}");
                }
            }
            else if (node.Expression is MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax receiver } access
                     && Catalog.BclType(receiver.Identifier.ValueText) is { } match)
            {
                // Unresolved static call on a known crypto type, e.g. a file missing its using directive.
                string function = Catalog.FunctionFor(match.Family, access.Name.Identifier.ValueText);
                Add(match.Family, match.Parameter ?? ParameterFrom(match.Family, node.ArgumentList), function, node, access.ToString());
            }

            base.VisitInvocationExpression(node);
        }

        public override void VisitObjectCreationExpression(ObjectCreationExpressionSyntax node)
        {
            HandleCreation(node, node.Type);
            base.VisitObjectCreationExpression(node);
        }

        public override void VisitImplicitObjectCreationExpression(ImplicitObjectCreationExpressionSyntax node)
        {
            HandleCreation(node, null);
            base.VisitImplicitObjectCreationExpression(node);
        }

        private void HandleCreation(BaseObjectCreationExpressionSyntax node, TypeSyntax? typeSyntax)
        {
            var type = model.GetTypeInfo(node).Type;
            if (type is not null && type.TypeKind != TypeKind.Error)
            {
                if (Match(type) is { } bcl)
                {
                    string? parameter = bcl.Parameter
                        ?? ParameterFrom(bcl.Family, node.ArgumentList)
                        ?? KeySizeFromInitializer(model, bcl.Family, node.Initializer)
                        ?? KeySizeOfInitialized(bcl.Family, node);
                    Add(bcl.Family, parameter, Catalog.FunctionForType(bcl.Family, type.Name), node, $"new {type.Name}");
                }
                else if (IsInNamespace(type, Catalog.PkcsNamespace) && Catalog.CmsCreations.TryGetValue(type.Name, out string? cmsFunction))
                {
                    AddCmsSigner(node, type.Name, cmsFunction, Resolve(node) as IMethodSymbol);
                }
                return;
            }

            // Not resolved: probably a third-party type (IdentityModel, BouncyCastle) we don't reference.
            string? name = typeSyntax switch
            {
                QualifiedNameSyntax q => q.Right.Identifier.ValueText,
                SimpleNameSyntax s => s.Identifier.ValueText,
                _ => null,
            };
            if (name is not null && Catalog.ThirdPartyTypes.TryGetValue(name, out var match))
            {
                Add(match.Family, ParameterFrom(match.Family, node.ArgumentList), match.Function, node, $"new {name}");
            }
            else if (name is not null && Catalog.CmsCreations.TryGetValue(name, out string? cmsFunction))
            {
                AddCmsSigner(node, name, cmsFunction, null);
            }
        }

        /// <summary>
        /// PQC032: a CMS signer. High unless the resolved constructor takes a quantum-safe key
        /// (.NET 10: MLDsa, SlhDsa, CompositeMLDsa), which makes it inventory.
        /// </summary>
        private void AddCmsSigner(BaseObjectCreationExpressionSyntax node, string typeName, string function, IMethodSymbol? constructor)
        {
            var safeKey = constructor?.Parameters
                .Select(p => Match(p.Type))
                .FirstOrDefault(m => m is { Family.Status: not QuantumStatus.Vulnerable });
            if (safeKey is { } key)
            {
                Add(key.Family, key.Parameter ?? ParameterFrom(key.Family, node.ArgumentList), function, node,
                    $"new {typeName}", Catalog.Cms.RuleId);
            }
            else
            {
                Add(Catalog.Cms, null, function, node, $"new {typeName}");
            }
        }

        /// <summary>The System.Security.Cryptography.Pkcs type a call is made on; by the receiver's type name when the call does not resolve.</summary>
        private string? CmsOwner(IMethodSymbol? method, InvocationExpressionSyntax node)
        {
            if (method is not null)
            {
                return IsInNamespace(method.ContainingType, Catalog.PkcsNamespace) ? method.ContainingType.Name : null;
            }
            // Roslyn keeps the name of a type it cannot resolve: SignedCms cms = ...; cms.CheckSignature(true).
            return node.Expression is MemberAccessExpressionSyntax access
                   && model.GetTypeInfo(access.Expression).Type is { TypeKind: TypeKind.Error } receiver
                ? receiver.Name
                : null;
        }

        public override void VisitMemberAccessExpression(MemberAccessExpressionSyntax node)
        {
            if (node.Expression is IdentifierNameSyntax left && node.Parent is not InvocationExpressionSyntax)
            {
                string owner = left.Identifier.ValueText;
                string member = node.Name.Identifier.ValueText;

                if (owner == "SecurityAlgorithms" && IsUnresolvedOrFrom(node, "Microsoft.IdentityModel")
                    && Catalog.SecurityAlgorithmsMembers.TryGetValue(member, out var alg))
                {
                    Add(alg.Family, alg.Parameter, alg.Function, node, node.ToString());
                }
                else if (Catalog.NSecMembers.TryGetValue($"{owner}.{member}", out var nsec) && IsUnresolvedOrFrom(node, "NSec"))
                {
                    Add(nsec.Family, nsec.Parameter, nsec.Function, node, node.ToString());
                }
                else if (owner == "HashAlgorithmName" && Catalog.HashAlgorithmNames.TryGetValue(member, out var hash)
                         && IsUnresolvedOrFrom(node, "System.Security.Cryptography"))
                {
                    Add(hash.Family, hash.Parameter, "digest", node, node.ToString());
                }
            }

            base.VisitMemberAccessExpression(node);
        }

        public override void VisitAssignmentExpression(AssignmentExpressionSyntax node)
        {
            // aes.KeySize = 128, or new AesCng { KeySize = 128 }: an explicit AES key size below 256 bits.
            if (node.IsKind(SyntaxKind.SimpleAssignmentExpression)
                && AssignedMemberName(node.Left) == "KeySize"
                && model.GetConstantValue(node.Right) is { HasValue: true, Value: int bits } && bits < 256
                && AssignedOwnerType(node) is { } owner && DerivesFromAny(owner, Catalog.AesTypes))
            {
                Add(Catalog.Aes, bits.ToString(), "keygen", node, $"{owner.Name}.KeySize");
            }

            // PQC030: options.EnabledSslProtocols = SslProtocols.Tls12, handler.SslProtocols |= SslProtocols.Tls11, ...
            bool orAssignment = node.IsKind(SyntaxKind.OrAssignmentExpression);
            if ((node.IsKind(SyntaxKind.SimpleAssignmentExpression) || orAssignment)
                && AssignedMemberName(node.Left) is { } member
                && TlsSetting(node.Left, member) is { } setting)
            {
                // TLS 1.2 alone blocks hybrid key exchange; with |= the versions already enabled are unknown.
                foreach (var (_, version) in Catalog.ReportedTlsVersions(TlsProtocolNames(node.Right), addsToDefaults: orAssignment))
                {
                    string[] notes = new[] { version.Note, setting.Note }.OfType<string>().ToArray();
                    Add(Catalog.Tls, version.Name, "other", node, setting.Name, severity: version.Severity,
                        kind: AssetKind.Protocol, notes: notes);
                }
            }

            base.VisitAssignmentExpression(node);
        }

        public override void VisitLiteralExpression(LiteralExpressionSyntax node)
        {
            if (node.IsKind(SyntaxKind.StringLiteralExpression)
                && Catalog.JoseAlgs.TryGetValue(node.Token.ValueText, out var alg))
            {
                Add(alg.Family, node.Token.ValueText, alg.Function, node, $"\"{node.Token.ValueText}\"");
            }

            // PQC031: "ssh-rsa", or a public key line "ssh-ed25519 AAAA... user@host".
            if (node.IsKind(SyntaxKind.StringLiteralExpression) && Catalog.SshKeyType(node.Token.ValueText) is { } sshType)
            {
                Add(Catalog.Ssh, sshType, "sign", node, $"\"{sshType}\"", severity: SshSeverity(sshType));
            }

            base.VisitLiteralExpression(node);
        }

        // ---- helpers ----

        /// <summary>
        /// "Type.Property" if the assigned property sets TLS versions (Catalog.TlsProtocolSettings), with the setting's
        /// note (Catalog.TlsSettingNotes); by property name alone when it does not resolve, e.g. Kestrel options without
        /// the ASP.NET Core shared framework, with a note only when a single setting has that name.
        /// </summary>
        private (string Name, string? Note)? TlsSetting(ExpressionSyntax left, string member)
        {
            if (Resolve(left) is { } symbol)
            {
                if (symbol is not IPropertySymbol property) return null;
                for (var type = property.ContainingType; type is not null; type = type.BaseType)
                {
                    string typeName = type.ToDisplayString();
                    if (Catalog.TlsProtocolSettings.TryGetValue(typeName, out string? name) && name == member)
                        return ($"{type.Name}.{member}", Catalog.TlsSettingNotes.GetValueOrDefault(typeName));
                }
                return null;
            }
            var types = Catalog.TlsProtocolSettings.Where(s => s.Value == member).Select(s => s.Key).ToList();
            if (types.Count == 0) return null;
            return (member, types.Count == 1 ? Catalog.TlsSettingNotes.GetValueOrDefault(types[0]) : null);
        }

        /// <summary>
        /// SslProtocols or SecurityProtocolType members an expression enables: from its constant value when it resolves
        /// (SslProtocols.Tls12 | SslProtocols.Tls13, (SecurityProtocolType)3072), else from the SslProtocols.X and
        /// SecurityProtocolType.X names in it.
        /// </summary>
        private HashSet<string> TlsProtocolNames(ExpressionSyntax expression)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            if (model.GetTypeInfo(expression).Type is INamedTypeSymbol { TypeKind: TypeKind.Enum } type
                && Catalog.TlsProtocolTypes.Contains(type.ToDisplayString())
                && model.GetConstantValue(expression) is { HasValue: true, Value: { } value })
            {
                long enabled = Convert.ToInt64(value);
                var members = type.GetMembers().OfType<IFieldSymbol>()
                    .Where(f => f.HasConstantValue)
                    .Select(f => (f.Name, Value: Convert.ToInt64(f.ConstantValue)))
                    .Where(m => m.Value != 0)
                    .ToList();
                // Single versions only: Default (Ssl3 | Tls) is covered by its parts.
                foreach (var (name, bits) in members)
                {
                    bool combined = members.Any(o => o.Value != bits && (bits & o.Value) == o.Value);
                    if (!combined && (enabled & bits) == bits) names.Add(name);
                }
                return names;
            }

            foreach (var access in expression.DescendantNodesAndSelf().OfType<MemberAccessExpressionSyntax>())
            {
                string? owner = access.Expression switch
                {
                    IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
                    MemberAccessExpressionSyntax qualified => qualified.Name.Identifier.ValueText,
                    _ => null,
                };
                if (owner is null || !Catalog.TlsProtocolTypeNames.Contains(owner)) continue;
                string member = access.Name.Identifier.ValueText;
                if (Catalog.TlsCombinedNames.TryGetValue(member, out var parts)) names.UnionWith(parts);
                else names.Add(member);
            }
            return names;
        }

        private ISymbol? Resolve(SyntaxNode node)
        {
            var info = model.GetSymbolInfo(node);
            return info.Symbol ?? info.CandidateSymbols.FirstOrDefault();
        }

        private bool IsUnresolvedOrFrom(ExpressionSyntax node, string namespacePrefix)
        {
            var symbol = Resolve(node);
            return symbol is null || IsInNamespace(symbol, namespacePrefix);
        }

        private static bool IsInNamespace(ISymbol symbol, string namespacePrefix) =>
            (symbol.ContainingNamespace?.ToDisplayString() ?? "").StartsWith(namespacePrefix, StringComparison.Ordinal);

        /// <summary>
        /// Family of a System.Security.Cryptography type or any of its base types, with the parameter
        /// when the type fixes it (SHA256 → SHA-256).
        /// </summary>
        private static (AlgorithmFamily Family, string? Parameter)? Match(ITypeSymbol? type)
        {
            if (type is INamedTypeSymbol { IsGenericType: true } generic && generic.TypeArguments.Length == 1
                && generic.ConstructedFrom.SpecialType == SpecialType.System_Nullable_T)
            {
                type = generic.TypeArguments[0];
            }

            for (var t = type; t is not null; t = t.BaseType)
            {
                if (IsCryptoType(t) && Catalog.BclType(t.Name) is { } match)
                {
                    return match;
                }
            }
            return null;
        }

        private static bool IsCryptoType(ITypeSymbol type) =>
            type.ContainingNamespace?.ToDisplayString() == "System.Security.Cryptography";

        /// <summary>True if the type or a base type is one of the named System.Security.Cryptography types.</summary>
        private static bool DerivesFromAny(ITypeSymbol type, IReadOnlySet<string> names)
        {
            for (var t = type; t is not null; t = t.BaseType)
            {
                if (IsCryptoType(t) && names.Contains(t.Name)) return true;
            }
            return false;
        }

        private static string? AssignedMemberName(ExpressionSyntax left) => left switch
        {
            MemberAccessExpressionSyntax access => access.Name.Identifier.ValueText,
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            _ => null,
        };

        /// <summary>The type whose member is assigned: x.KeySize → the type of x; new T { KeySize = ... } → T.</summary>
        private ITypeSymbol? AssignedOwnerType(AssignmentExpressionSyntax node) => node.Left switch
        {
            MemberAccessExpressionSyntax access => model.GetTypeInfo(access.Expression).Type,
            IdentifierNameSyntax when node.Parent is InitializerExpressionSyntax { Parent: BaseObjectCreationExpressionSyntax creation }
                => model.GetTypeInfo(creation).Type,
            _ => null,
        };

        private string? ParameterFrom(AlgorithmFamily family, ArgumentListSyntax? arguments) =>
            ParameterFrom(model, family, arguments, 0);

        /// <summary>
        /// Key size from an int constant (RSA.Create(2048)), a parameter set from an identifier
        /// (MLDsaAlgorithm.MLDsa65), or either of those where an argument variable was created
        /// (new RsaSecurityKey(_rsa) where _rsa = RSA.Create(2048)).
        /// </summary>
        private static string? ParameterFrom(SemanticModel semantic, AlgorithmFamily family, ArgumentListSyntax? arguments, int depth)
        {
            if (arguments is null) return null;
            foreach (var argument in arguments.Arguments)
            {
                if (Catalog.HasCurve(family))
                {
                    foreach (var call in argument.Expression.DescendantNodesAndSelf().OfType<InvocationExpressionSyntax>())
                    {
                        if (CurveFromCreate(semantic, call) is { } curve) return curve;
                    }
                }

                if (family == Catalog.Rsa || family == Catalog.Dsa)
                {
                    var constant = semantic.GetConstantValue(argument.Expression);
                    if (constant is { HasValue: true, Value: int bits } && bits >= 512) return bits.ToString();
                }

                foreach (var name in argument.Expression.DescendantNodesAndSelf().OfType<IdentifierNameSyntax>())
                {
                    string? parameter = Catalog.ParameterFromName(name.Identifier.ValueText);
                    if (parameter is not null) return parameter;
                }

                string? fromVariable = ParameterFromVariable(semantic, family, argument.Expression, depth);
                if (fromVariable is not null) return fromVariable;
            }
            return null;
        }

        /// <summary>
        /// Follows a local, field or property back to its initializer and reads the parameter there (arguments, or
        /// KeySize in an object initializer); else from a KeySize assigned to it later.
        /// </summary>
        private static string? ParameterFromVariable(SemanticModel semantic, AlgorithmFamily family, ExpressionSyntax expression, int depth)
        {
            if (depth > 2) return null;
            var symbol = semantic.GetSymbolInfo(expression).Symbol;
            if (symbol is not (ILocalSymbol or IFieldSymbol or IPropertySymbol)) return null;

            foreach (var reference in symbol.DeclaringSyntaxReferences)
            {
                ExpressionSyntax? initializer = reference.GetSyntax() switch
                {
                    VariableDeclaratorSyntax v => v.Initializer?.Value,
                    PropertyDeclarationSyntax p => p.Initializer?.Value ?? p.ExpressionBody?.Expression,
                    _ => null,
                };
                if (initializer is null) continue;

                var declaringModel = ModelFor(semantic, initializer.SyntaxTree);
                var arguments = initializer switch
                {
                    InvocationExpressionSyntax invocation => invocation.ArgumentList,
                    BaseObjectCreationExpressionSyntax creation => creation.ArgumentList,
                    _ => null,
                };
                string? parameter = (Catalog.HasCurve(family) ? CurveFromCreate(declaringModel, initializer) : null)
                    ?? ParameterFrom(declaringModel, family, arguments, depth + 1)
                    ?? (initializer is BaseObjectCreationExpressionSyntax created
                        ? KeySizeFromInitializer(declaringModel, family, created.Initializer)
                        : null);
                if (parameter is not null) return parameter;
            }
            return KeySizeAssigned(semantic, symbol, family);
        }

        /// <summary>
        /// The curve ECCurve.CreateFromFriendlyName, CreateFromValue or CreateFromOid selects with a constant string:
        /// a NIST curve by any of its names or OIDs (nistP384, ECDSA_P384, secp384r1, 1.3.132.0.34 → P-384), another
        /// curve by its name. CreateFromOid takes new Oid("..."), Oid.FromFriendlyName("...", group) or
        /// Oid.FromOidValue("...", group). A name that is not a constant (read from configuration): null.
        /// </summary>
        private static string? CurveFromCreate(SemanticModel semantic, ExpressionSyntax expression)
        {
            if (expression is not InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax access } invocation
                || access.Name.Identifier.ValueText is not ("CreateFromFriendlyName" or "CreateFromValue" or "CreateFromOid")
                || invocation.ArgumentList.Arguments.Count == 0
                || !IsMemberOf(semantic, invocation, "ECCurve"))
            {
                return null;
            }

            ExpressionSyntax? name = invocation.ArgumentList.Arguments[0].Expression;
            if (access.Name.Identifier.ValueText == "CreateFromOid") name = OidName(semantic, name);
            return name is not null && semantic.GetConstantValue(name) is { HasValue: true, Value: string value }
                ? Catalog.CurveFromName(value)
                : null;
        }

        /// <summary>The string an Oid is made from: new Oid("1.3.132.0.34"), Oid.FromFriendlyName("nistP384", group), Oid.FromOidValue(...).</summary>
        private static ExpressionSyntax? OidName(SemanticModel semantic, ExpressionSyntax oid) => oid switch
        {
            BaseObjectCreationExpressionSyntax { ArgumentList.Arguments: [var value, ..] }
                when IsMemberOf(semantic, oid, "Oid") => value.Expression,
            InvocationExpressionSyntax
            {
                Expression: MemberAccessExpressionSyntax { Name.Identifier.ValueText: "FromFriendlyName" or "FromOidValue" },
                ArgumentList.Arguments: [var value, ..],
            } when IsMemberOf(semantic, oid, "Oid") => value.Expression,
            _ => null,
        };

        /// <summary>
        /// True if a call or creation is a member of the named System.Security.Cryptography type, or, when it does not
        /// resolve (the crypto namespace is not imported or referenced), if it is written with that type's name.
        /// </summary>
        private static bool IsMemberOf(SemanticModel semantic, ExpressionSyntax call, string typeName)
        {
            var info = semantic.GetSymbolInfo(call);
            if ((info.Symbol ?? info.CandidateSymbols.FirstOrDefault()) is { } symbol)
            {
                return symbol.ContainingType is { } type && type.Name == typeName && IsCryptoType(type);
            }
            var written = call switch
            {
                InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax access } => access.Expression,
                ObjectCreationExpressionSyntax creation => creation.Type,
                _ => null,
            };
            return written switch
            {
                IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
                QualifiedNameSyntax qualified => qualified.Right.Identifier.ValueText,
                MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
                _ => null,
            } == typeName;
        }

        private static SemanticModel ModelFor(SemanticModel semantic, SyntaxTree tree) =>
            tree == semantic.SyntaxTree ? semantic : semantic.Compilation.GetSemanticModel(tree, ignoreAccessibility: true);

        /// <summary>KeySize in an object initializer: new RSACng { KeySize = 1024 }, new DSACryptoServiceProvider { KeySize = 1024 }.</summary>
        private static string? KeySizeFromInitializer(SemanticModel semantic, AlgorithmFamily family, InitializerExpressionSyntax? initializer)
        {
            if (initializer is null || !Catalog.HasKeySize(family)) return null;
            foreach (var assignment in initializer.Expressions.OfType<AssignmentExpressionSyntax>())
            {
                if (AssignedMemberName(assignment.Left) == "KeySize" && assignment.Left is IdentifierNameSyntax
                    && semantic.GetConstantValue(assignment.Right) is { HasValue: true, Value: int bits })
                {
                    return Catalog.ParameterFromKeySize(family, bits);
                }
            }
            return null;
        }

        /// <summary>
        /// The size set later on the local, field or property a creation initializes or is assigned to:
        /// using RSA rsa = RSA.Create(); rsa.KeySize = 1024;
        /// </summary>
        private string? KeySizeOfInitialized(AlgorithmFamily family, ExpressionSyntax creation)
        {
            if (!Catalog.HasKeySize(family)) return null;
            ISymbol? target = creation.Parent switch
            {
                EqualsValueClauseSyntax { Parent: VariableDeclaratorSyntax variable } => model.GetDeclaredSymbol(variable),
                EqualsValueClauseSyntax { Parent: PropertyDeclarationSyntax property } => model.GetDeclaredSymbol(property),
                AssignmentExpressionSyntax assignment when assignment.Right == creation => Resolve(assignment.Left),
                _ => null,
            };
            return target is ILocalSymbol or IFieldSymbol or IPropertySymbol ? KeySizeAssigned(model, target, family) : null;
        }

        /// <summary>
        /// The parameter set by `x.KeySize = constant` on the same local, field or property (compared as symbols).
        /// A local is searched for in the member that declares it (the whole file for top-level statements, where each
        /// statement is a member of its own); a field or property in every declaration of its type, partial ones in
        /// other files included, since the size is often set in a constructor. Several different sizes: unknown.
        /// </summary>
        private static string? KeySizeAssigned(SemanticModel semantic, ISymbol symbol, AlgorithmFamily family)
        {
            if (!Catalog.HasKeySize(family)) return null;
            var type = symbol switch
            {
                ILocalSymbol local => local.Type,
                IFieldSymbol field => field.Type,
                IPropertySymbol property => property.Type,
                _ => null,
            };
            if (Match(type)?.Family != family) return null; // only an RSA, DSA, ECDsa or ECDiffieHellman variable

            IEnumerable<SyntaxNode> scopes = symbol is ILocalSymbol
                ? symbol.DeclaringSyntaxReferences.Select(r => LocalScope(r.GetSyntax()))
                : symbol.ContainingType.DeclaringSyntaxReferences.Select(r => r.GetSyntax());

            var sizes = new HashSet<int>();
            foreach (var scope in scopes)
            {
                var scopeModel = ModelFor(semantic, scope.SyntaxTree);
                foreach (var assignment in scope.DescendantNodes().OfType<AssignmentExpressionSyntax>())
                {
                    if (assignment.IsKind(SyntaxKind.SimpleAssignmentExpression)
                        && assignment.Left is MemberAccessExpressionSyntax access
                        && AssignedMemberName(access) == "KeySize"
                        && SymbolEqualityComparer.Default.Equals(scopeModel.GetSymbolInfo(access.Expression).Symbol, symbol)
                        && scopeModel.GetConstantValue(assignment.Right) is { HasValue: true, Value: int bits })
                    {
                        sizes.Add(bits);
                    }
                }
            }
            return sizes.Count == 1 ? Catalog.ParameterFromKeySize(family, sizes.Single()) : null;
        }

        /// <summary>Where a local can be used: the member that declares it, or the whole file for a top-level statement.</summary>
        private static SyntaxNode LocalScope(SyntaxNode declaration)
        {
            var member = declaration.FirstAncestorOrSelf<MemberDeclarationSyntax>();
            return member is null or GlobalStatementSyntax ? declaration.SyntaxTree.GetRoot() : member;
        }

        private void Add(AlgorithmFamily family, string? parameter, string function, SyntaxNode node, string symbol,
            string? ruleId = null, Severity? severity = null, AssetKind kind = AssetKind.Algorithm, IReadOnlyList<string>? notes = null)
        {
            var span = node.GetLocation().GetLineSpan();
            var position = span.StartLinePosition;
            var text = node.SyntaxTree.GetText();
            string snippet = Trim(text.Lines[position.Line].ToString());

            findings.Add(new Finding(
                family, parameter, function, severity ?? Catalog.SeverityFor(family, function),
                file, position.Line + 1, position.Character + 1, symbol, snippet)
            {
                RuleId = ruleId ?? family.RuleId,
                Kind = kind,
                Notes = notes ?? [],
                EndLine = span.EndLinePosition.Line + 1,
                EndColumn = span.EndLinePosition.Character + 1,
            });
        }
    }
}

/// <param name="OpenSsl">The OpenSSL version servers run on: decides the TLS groups their configuration leaves to it.</param>
public sealed record ScanOptions(string Path, IReadOnlyList<string> Exclude, Profile Profile = Profile.Nist, OpenSslRelease? OpenSsl = null);
