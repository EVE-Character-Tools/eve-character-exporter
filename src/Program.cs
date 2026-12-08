using System.Diagnostics;

namespace EveConsole.Export;

internal static class Program
{
    internal static async Task<int> Main(string[] args)
    {
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
        return await Run(args, http, url => Process.Start(new ProcessStartInfo(url.AbsoluteUri) { UseShellExecute = true }));
    }

    internal static async Task<int> Run(string[] args, HttpClient http, Action<Uri> openBrowser)
    {
        if (args is ["--version"]) { Console.WriteLine("0.1.0"); return 0; }
        if (args is not ["export-character", "--output", var output]) {
            Console.Error.WriteLine("Expected export-character --output PATH.");
            return 1;
        }
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(20));
        ConsoleCancelEventHandler cancel = (_, e) => { e.Cancel = true; timeout.Cancel(); };
        Console.CancelKeyPress += cancel;
        try {
            http.DefaultRequestHeaders.UserAgent.ParseAdd("EveCharacterExporter/0.1.0");
            Console.WriteLine("Waiting for EVE sign-in...");
            var pilot = await new EveConsole.Auth.EsiAuthService(http).LoginForExport(openBrowser, timeout.Token);
            return await Snapshot.Write(http, pilot, Path.GetFullPath(output), Console.WriteLine, timeout.Token) ? 0 : 2;
        }
        catch (OperationCanceledException) { Console.Error.WriteLine("Sign-in or export was cancelled or timed out."); return 3; }
        catch (Exception ex) {
            // Only locally authored messages may appear in the launcher. HTTP bodies and callback URLs can carry private values.
            Console.Error.WriteLine(ex is ExportError ? ex.Message : "Retail export failed (" + ex.GetType().Name + ").");
            return 1;
        }
        finally { Console.CancelKeyPress -= cancel; }
    }
}

internal sealed class ExportError(string message) : Exception(message);
