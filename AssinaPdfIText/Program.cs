using iText.Kernel.Pdf;
using iText.Signatures;
using Org.BouncyCastle.Security;
using System.Security.Cryptography.X509Certificates;

class Program
{
    static void Main(string[] args)
    {
        string inputPdf = "D:/Trabalho - Assinatura Digital.pdf";
        string outputPdf = $"D:/PDF - Assinado {DateTime.Now:yyyy-MM-dd HH-mm}.pdf";
        string certPath = "D:/certificado.pfx";
        string certPassword = "1234";

        X509Certificate2 cert = new(certPath, certPassword, X509KeyStorageFlags.Exportable);

        var pk = DotNetUtilities.GetKeyPair(cert.GetRSAPrivateKey()).Private;
        var chain = new[] { DotNetUtilities.FromX509Certificate(cert) };

        PdfReader reader = new(inputPdf);
        PdfWriter writer = new(outputPdf);
        PdfSigner signer = new(reader, writer, new StampingProperties());

        PdfSignatureAppearance appearance = signer.GetSignatureAppearance();
        appearance
            .SetReason("Assinatura digital")
            .SetLocation("Brasil")
            .SetReuseAppearance(false);

        signer.SetFieldName("AssinaturaDigital");

        IExternalSignature pks = new PrivateKeySignature(pk, "SHA-256");

        signer.SignDetached(pks, chain, null, null, null, 0, PdfSigner.CryptoStandard.CADES);
    }
}
