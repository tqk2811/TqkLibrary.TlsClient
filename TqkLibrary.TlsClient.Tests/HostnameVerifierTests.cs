using System;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TqkLibrary.TlsClient.Native.Helpers;
using Xunit;

namespace TqkLibrary.TlsClient.Tests
{
    public class HostnameVerifierTests
    {
        private static X509Certificate2 CreateCert(Action<SubjectAlternativeNameBuilder> san)
        {
            using RSA rsa = RSA.Create(2048);
            var req = new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var builder = new SubjectAlternativeNameBuilder();
            san(builder);
            req.CertificateExtensions.Add(builder.Build());
            return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        }

        [Theory] // An IP-literal host matches the SAN iPAddress entry (v4, v6 and bracketed v6 as in Uri.IdnHost).
        [InlineData("127.0.0.1")]
        [InlineData("::1")]
        [InlineData("[::1]")]
        public void IpHost_MatchesSanIpAddress(string host)
        {
            using X509Certificate2 cert = CreateCert(b =>
            {
                b.AddIpAddress(IPAddress.Parse("127.0.0.1"));
                b.AddIpAddress(IPAddress.IPv6Loopback);
            });
            Assert.True(HostnameVerifier.Matches(cert, host));
        }

        [Fact]
        public void IpHost_DifferentIp_DoesNotMatch()
        {
            using X509Certificate2 cert = CreateCert(b => b.AddIpAddress(IPAddress.Parse("127.0.0.1")));
            Assert.False(HostnameVerifier.Matches(cert, "127.0.0.2"));
        }

        [Theory] // A wildcard needs at least two labels after "*." ("*.com" must not match every .com host).
        [InlineData("*.example.com", "a.example.com", true)]
        [InlineData("*.example.com", "a.b.example.com", false)]
        [InlineData("*.com", "example.com", false)]
        public void Wildcard_Rules(string pattern, string host, bool expected)
        {
            using X509Certificate2 cert = CreateCert(b => b.AddDnsName(pattern));
            Assert.Equal(expected, HostnameVerifier.Matches(cert, host));
        }
    }
}
