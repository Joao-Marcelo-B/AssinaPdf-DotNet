using Spire.Pdf;
using Spire.Pdf.Security;

namespace AssinaPdf;

class Program
{
    static void Main(string[] args)
    {
        PdfDocument doc = new PdfDocument();

        doc.LoadFromFile("D:/Trabalho - Assinatura Digital.pdf");

        PdfCertificate cert = new PdfCertificate("D:/certificado.pfx", "1234");

        PdfSignature signature = new PdfSignature(doc, doc.Pages[doc.Pages.Count - 1], cert, "cert");

        signature.DocumentPermissions = PdfCertificationFlags.ForbidChanges | PdfCertificationFlags.AllowFormFill;

        doc.SaveToFile($"D:/PDF - Assinado {DateTime.Now:yyyy-MM-dd HH-mm}.pdf");
        doc.Close();
    }
}