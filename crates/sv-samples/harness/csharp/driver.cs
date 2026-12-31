using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;

// C# 7.3, so that .NET Framework can compile it too.
internal static class Program
{
    private static async Task Show(bool fresh = false)
    {
@db         string line;
@db,postgres         Npgsql.NpgsqlConnection.ClearAllPools();
@db,mysql         MySqlConnector.MySqlConnection.ClearAllPools();
@db,sql_server         Microsoft.Data.SqlClient.SqlConnection.ClearAllPools();
@db         using (var connection = await Database.OpenConnectionAsync())
@db         using (var command = connection.CreateCommand())
@db         {
@db             command.CommandText = Environment.GetEnvironmentVariable("SQL");
@db             line = Convert.ToString(await command.ExecuteScalarAsync()) ?? "";
@db         }
@api         var value = await Api.CallAsync();
@api         var line = value.IsSuccessStatusCode ? await value.Content.ReadAsStringAsync() : "refused";
@cert,rot         var value = await ClientCertificate.LoadAsync(fresh);
@cert,once         var value = await ClientCertificate.LoadAsync();
@cert         var line = value.HasPrivateKey ? value.Subject : "no key";
@ssh,rot         var value = await SshKey.LoadAsync(fresh);
@ssh,once         var value = await SshKey.LoadAsync();
@ssh         var line = Convert.ToBase64String(value.HostKeyAlgorithms.First().Data);
@fields,rot         var value = await VaultSecret.ReadFieldsAsync(fresh);
@fields,once         var value = await VaultSecret.ReadFieldsAsync();
@fields         var line = string.Join("\n", value.Select(f => f.Key + "\t" + f.Value));
        Console.Write("==\n" + line + "\n");
    }

@rot     private static void Tell(string what)
@rot     {
@rot         using (var shell = Process.Start("sh", "-c $" + what))
@rot         {
@rot             shell.WaitForExit();
@rot             if (shell.ExitCode != 0) throw new Exception(what);
@rot         }
@rot     }

    private static async Task Main()
    {
        await Show();
@rot         await Show();
@rot         Tell("ROTATE");
@rot         await Show();
@rot,value         await Show(true);
@rot,signs         Tell("BREAK");
@rot,signs         try
@rot,signs         {
@rot,signs             await Show();
@rot,signs         }
@rot,signs         catch (System.Data.Common.DbException e)
@rot,signs         {
@rot,signs             Console.Error.WriteLine(e.Message);
@rot,signs             Console.Write("==\nrefused\n");
@rot,signs         }
    }
}
