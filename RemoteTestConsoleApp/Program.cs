using System;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading.Tasks;

namespace TlsChecker
{
    class Program
    {
        static async Task Main(string[] args)
        {
            string host = "example.com;
            int port = 443;

            Console.WriteLine("========================================");
            Console.WriteLine("   TLS Version & Cipher Checker Tool");
            Console.WriteLine("========================================\n");

            Console.WriteLine($"Target Host: {host}:{port}\n");

            // Test all TLS versions
            SslProtocols[] protocolsToTest = new SslProtocols[]
            {
                SslProtocols.Tls,
                SslProtocols.Tls11,
                SslProtocols.Tls12,
#if NET6_0_OR_GREATER
                SslProtocols.Tls13 // Only available in .NET 6+
#endif
            };

            foreach (var protocol in protocolsToTest)
            {
                await TestTlsVersion(host, port, protocol);
            }

            Console.WriteLine("\nTesting completed.");
            Console.WriteLine("Press any key to exit...");
            Console.ReadKey();
        }

        private static async Task TestTlsVersion(string host, int port, SslProtocols protocol)
        {
            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(host, port);

                using var ssl = new SslStream(client.GetStream(), false,
                    (sender, cert, chain, errors) => true); // Accept all certs for testing

                await ssl.AuthenticateAsClientAsync(host, null, protocol, false);

                Console.WriteLine($"[SUCCESS] TLS {protocol} negotiated");
                Console.WriteLine($"  Negotiated Protocol: {ssl.SslProtocol}");
                Console.WriteLine($"  Cipher: {ssl.CipherAlgorithm} ({ssl.CipherStrength} bits)");
                Console.WriteLine($"  Hash: {ssl.HashAlgorithm} ({ssl.HashStrength} bits)");
                Console.WriteLine($"  Key Exchange: {ssl.KeyExchangeAlgorithm} ({ssl.KeyExchangeStrength} bits)");
                Console.WriteLine($"  Certificate Subject: {ssl.RemoteCertificate.Subject}");
                Console.WriteLine($"  Certificate Issuer: {ssl.RemoteCertificate.Issuer}\n");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[FAILED] TLS {protocol} - {ex.Message}\n");
            }
        }
    }
}
