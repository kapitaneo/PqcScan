namespace PqcScan.Tests;

/// <summary>Reading nginx configuration: syntax, inheritance, include, listen and server_name forms.</summary>
public class NginxConfigTests
{
    private static IReadOnlyList<NginxServer> Load(params (string Path, string Text)[] files)
    {
        using var dir = new TempDir();
        var paths = files.Select(f => dir.Write(f.Path, f.Text)).Where(p => p.EndsWith(".conf")).ToList();
        return NginxConfig.Load(dir.Path, paths, f => Path.GetRelativePath(dir.Path, f).Replace('\\', '/')).Servers;
    }

    private static NginxServer One(string text) => Assert.Single(Load(("nginx.conf", text)));

    [Fact]
    public void Quotes_comments_and_positions()
    {
        var server = One("""
            # ssl_ecdh_curve P-521;
            http {
                server { # a comment { with a brace
                    listen 443 ssl; server_name a.test;
                    ssl_ecdh_curve "X25519MLKEM768 / X25519:prime256v1"; # ssl_ecdh_curve P-384;
                    add_header X "a;b{#}";
                    ssl_ciphers a#b;
                }
            }
            """);
        Assert.Equal("X25519MLKEM768 / X25519:prime256v1", server.Groups.Value);
        Assert.Equal((5, 9), (server.Groups.Directive!.Line, server.Groups.Directive.Column));
        Assert.Equal("nginx.conf", server.Groups.Directive.File);
    }

    [Fact]
    public void Server_values_override_http_values()
    {
        var servers = Load(("nginx.conf", """
            http {
                ssl_protocols TLSv1.3;
                ssl_ecdh_curve X25519;
                server { listen 443 ssl; server_name a.test; }
                server { listen 443 ssl; server_name b.test; ssl_ecdh_curve P-384; ssl_protocols TLSv1.2 TLSv1.3; }
                ssl_prefer_server_ciphers on;
            }
            """));
        Assert.Equal(["X25519", "P-384"], servers.Select(s => s.Groups.Value));
        Assert.Equal([["Tls13"], ["Tls12", "Tls13"]], servers.Select(s => s.Versions!.ToArray()));
        Assert.All(servers, s => Assert.True(s.PrefersServerOrder)); // http values apply wherever they are written
    }

    [Fact]
    public void Ssl_conf_command_groups_override_ssl_ecdh_curve()
    {
        var servers = Load(("nginx.conf", """
            http {
                ssl_ecdh_curve X25519;
                ssl_conf_command Groups X25519MLKEM768;
                server { listen 443 ssl; server_name inherits.test; }
                server { listen 443 ssl; server_name overrides.test; ssl_ecdh_curve P-384; }
                server { listen 443 ssl; server_name own-commands.test; ssl_conf_command Options PrioritizeChaCha; }
                server { listen 443 ssl; server_name last.test; ssl_conf_command Groups P-256; ssl_conf_command curves P-521; }
            }
            """));
        // ssl_conf_command is inherited only by servers that have none of their own; Curves is a synonym for Groups.
        Assert.Equal(["X25519MLKEM768", "X25519MLKEM768", "X25519", "P-521"], servers.Select(s => s.Groups.Value));
        Assert.Equal("ssl_conf_command", servers[0].Groups.Directive!.Name);
    }

    [Theory]
    [InlineData("listen 443 ssl;", "a.test:443")]
    [InlineData("listen 443 ssl http2 default_server;", "a.test:443")]
    [InlineData("listen [::]:443 ssl;", "a.test:443")]
    [InlineData("listen 443 ssl; listen [::]:443 ssl ipv6only=on;", "a.test:443")]
    [InlineData("listen 443 ssl; listen 8443 ssl; listen 80;", "a.test:443,a.test:8443")]
    [InlineData("listen 192.0.2.1:9443 ssl;", "a.test:9443")]
    [InlineData("listen [2001:db8::1]:9443 ssl;", "a.test:9443")]
    [InlineData("listen [::1] ssl;", "a.test:80")]
    [InlineData("listen localhost ssl;", "a.test:80")]
    [InlineData("listen 443 quic reuseport;", "a.test:443")]
    [InlineData("listen 443; ssl on;", "a.test:443")] // before nginx 1.25.1
    public void Listen_forms(string listen, string endpoints) =>
        Assert.Equal(endpoints, string.Join(',', One($"http {{ server {{ {listen} server_name a.test; ssl_protocols TLSv1.3; }} }}").Endpoints.Select(e => e.Name)));

    [Theory]
    [InlineData("server_name a.test b.test;", "a.test:443,b.test:443")]
    [InlineData("server_name .example.test *.example.org;", ".example.test:443,*.example.org:443")]
    [InlineData("server_name _;", "*:443")]
    [InlineData("server_name \"\";", "*:443")]
    [InlineData("", "*:443")]
    [InlineData("server_name a.test A.test;", "a.test:443")]
    public void Server_names(string names, string endpoints) =>
        Assert.Equal(endpoints, string.Join(',', One($"http {{ server {{ listen 443 ssl; {names} ssl_protocols TLSv1.3; }} }}").Endpoints.Select(e => e.Name)));

    [Fact]
    public void Include_is_relative_to_the_main_configuration_and_takes_masks()
    {
        var servers = Load(
            ("nginx/nginx.conf", "http { include tls.inc; include sites/*.conf; }"),
            ("nginx/tls.inc", "ssl_ecdh_curve X25519;\nssl_protocols TLSv1.3;"),
            ("nginx/sites/b.conf", "server { listen 443 ssl; server_name b.test; include snippets/pq.inc; }"),
            ("nginx/sites/a.conf", "server { listen 443 ssl; server_name a.test; }"),
            ("nginx/snippets/pq.inc", "\n  ssl_ecdh_curve X25519MLKEM768;"));
        Assert.Equal(["a.test:443", "b.test:443"], servers.SelectMany(s => s.Endpoints).Select(e => e.Name)); // each once
        Assert.Equal(["X25519", "X25519MLKEM768"], servers.Select(s => s.Groups.Value));
        Assert.Equal(("nginx/snippets/pq.inc", 2, 3), (servers[1].Groups.Directive!.File, servers[1].Groups.Directive!.Line, servers[1].Groups.Directive!.Column));
        Assert.All(servers, s => Assert.Empty(s.MissingIncludes));
    }

    [Fact]
    public void Include_outside_the_scan_or_missing_leaves_values_unknown()
    {
        using var dir = new TempDir();
        dir.Write("outside.inc", "ssl_ecdh_curve P-521;");
        string main = dir.Write("scan/nginx.conf", """
            http {
                ssl_ecdh_curve X25519;
                server { listen 443 ssl; server_name a.test; include ../outside.inc; }
                server { listen 443 ssl; server_name b.test; include /etc/nginx/tls.conf; ssl_ecdh_curve P-384; }
            }
            """);
        var servers = NginxConfig.Load(Path.Combine(dir.Path, "scan"), [main], f => f).Servers;
        // The include may set the groups for a.test, so the http value is not claimed for it.
        Assert.Equal((null, NginxValueSource.NotKnown), (servers[0].Groups.Value, servers[0].Groups.Source));
        Assert.Equal(["../outside.inc"], servers[0].MissingIncludes);
        Assert.Equal(("P-384", NginxValueSource.Config), (servers[1].Groups.Value, servers[1].Groups.Source));
    }

    [Fact]
    public void Include_cycles_end()
    {
        var servers = Load(("nginx.conf", "http { include a.inc; }"),
            ("a.inc", "include a.inc; server { listen 443 ssl; server_name a.test; ssl_protocols TLSv1.3; }"));
        Assert.Single(servers);
    }

    [Theory]
    [InlineData("", "OpenSslBuild")]
    [InlineData("ssl_ecdh_curve auto;", "OpenSslBuild")]
    [InlineData("ssl_ecdh_curve X25519;", "Config")]
    [InlineData("ssl_ecdh_curve DEFAULT;", "Config")] // the list as written; TlsGroupList reads DEFAULT
    public void Where_the_groups_come_from(string directive, string source) =>
        Assert.Equal(source, One($"http {{ server {{ listen 443 ssl; ssl_protocols TLSv1.3; {directive} }} }}").Groups.Source.ToString());

    [Fact]
    public void A_server_file_on_its_own_may_inherit_from_an_http_block_that_is_not_there()
    {
        var server = Assert.Single(Load(("conf.d/app.conf", "server { listen 443 ssl; server_name a.test; ssl_certificate a.pem; }")));
        Assert.Equal(NginxValueSource.NotKnown, server.Groups.Source);
        Assert.Null(server.Versions);
    }

    [Theory]
    [InlineData("http { server { listen 80; server_name a.test; ssl_protocols TLSv1.2; } }")]                 // no TLS listener
    [InlineData("http { server { listen 443; ssl_protocols TLSv1.2; } }")]                                    // listen without ssl
    [InlineData("stream { server { listen 443 ssl; ssl_ecdh_curve X25519; } }")]                              // not http
    [InlineData("http { server { listen 443 ssl; ssl_reject_handshake on; ssl_protocols TLSv1.2; } }")]       // answers no handshake
    [InlineData("http { upstream b { server 192.0.2.1:443; } }")]
    [InlineData("[server]\nlisten = 443 ssl\nssl_protocols = TLSv1.2\n")]                                     // ini style
    [InlineData("server {\n  listen = \"443 ssl\"\n  ssl_protocols = [\"TLSv1.2\"]\n}")]                      // HOCON
    [InlineData("<VirtualHost *:443>\n  SSLProtocol TLSv1.2\n</VirtualHost>")]                                // Apache
    [InlineData("server { listen 443 ssl; ssl_protocols TLSv1.2;")]                                           // not closed
    [InlineData("")]
    public void Not_a_tls_server(string text) => Assert.Empty(Load(("app.conf", text)));

    [Fact]
    public void Lua_blocks_are_skipped()
    {
        var server = One("""
            http {
                init_by_lua_block { local s = 'it' .. "{" ; t = { a = 1 } }
                server { listen 443 ssl; server_name ${HOST}; ssl_protocols TLSv1.3; }
            }
            """);
        Assert.Equal("${HOST}:443", server.Endpoints.Single().Name);
    }
}
