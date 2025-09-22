using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using iText.Kernel.Pdf;
using iText.Signatures;
using iText.Kernel.Crypto;                  
using iText.Commons.Bouncycastle.Cert;       
using iText.Bouncycastle.X509;            
using Org.BouncyCastle.X509;                 

namespace AssinarPdf;

public class Program
{

    static string origemPdf = @"D:\Trabalho - Assinatura Digital.pdf";
    static string destinoPdf = @$"D:\PDF - Assinado Digitalmente {DateTime.Now:yyyy-MM-dd HH-mm}.pdf";
    static string caminhoPfx = @"D:\certificado.pfx";
    static string senhaCertificado = "1234";

    public static void Main(string[] args)
    {
        AssinarPdf();
        VerificarPdf();
    }

    static void AssinarPdf()
    {
        var cert = new X509Certificate2(
            caminhoPfx, senhaCertificado,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet
        );

        IX509Certificate[] chainWrappers = BuildITextChain(cert);

        var props = new SignerProperties().SetFieldName("Signature");

        using var reader = new PdfReader(origemPdf);
        using var fout = new FileStream(destinoPdf, FileMode.Create, FileAccess.ReadWrite);
        var signer = new PdfSigner(reader, fout, new StampingProperties().UseAppendMode());
        signer.SetSignerProperties(props);

        using var rsa = cert.GetRSAPrivateKey();
        if (rsa is null)
            throw new InvalidOperationException("Chave RSA não encontrada no PFX.");

        var rsaParams = rsa.ExportParameters(true);
        using var rsaCsp = new RSACryptoServiceProvider();
        rsaCsp.ImportParameters(rsaParams);

        IExternalSignature externalSig = new RsaExternalSignature(rsa, DigestAlgorithms.SHA256);

        signer.SignDetached(
            externalSig,
            chainWrappers,
            null, null, null,
            0,
            PdfSigner.CryptoStandard.CMS
        );

        Console.WriteLine($"OK! PDF assinado em: {destinoPdf}");
    }

    static IX509Certificate[] BuildITextChain(X509Certificate2 leaf)
    {
        var x509Chain = new X509Chain
        {
            ChainPolicy = { RevocationMode = X509RevocationMode.NoCheck }
        };
        x509Chain.Build(leaf);

        var parser = new X509CertificateParser();
        var list = new System.Collections.Generic.List<IX509Certificate>();
        foreach (var el in x509Chain.ChainElements)
        {
            var bc = parser.ReadCertificate(el.Certificate.RawData);
            list.Add(new X509CertificateBC(bc));
        }
        return list.ToArray();
    }

    static void VerificarPdf()
    {
        using var pdf = new PdfDocument(new PdfReader(destinoPdf));
        var util = new SignatureUtil(pdf);
        var names = util.GetSignatureNames();
        if (names.Count == 0)
        {
            Console.WriteLine("Nenhuma assinatura encontrada.");
            return;
        }

        Console.WriteLine($"Assinaturas encontradas ({names.Count}):");
        foreach (var n in names)
        {
            var pkcs7 = util.ReadSignatureData(n);
            bool ok = pkcs7.VerifySignatureIntegrityAndAuthenticity();
            var signerCert = pkcs7.GetSigningCertificate();
            Console.WriteLine($" - {n}: {(ok ? "VÁLIDA" : "INVÁLIDA")} | Subject: {signerCert?.GetSubjectDN()}");
        }
    }
}
