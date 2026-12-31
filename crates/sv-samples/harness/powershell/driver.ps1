$ErrorActionPreference = 'Stop'
@db . $PSScriptRoot/Database.ps1
@api . $PSScriptRoot/Api.ps1
@cert . $PSScriptRoot/Certificate.ps1
@ssh . $PSScriptRoot/SshKey.ps1
@fields . $PSScriptRoot/Secret.ps1

function Show($Value) {
@db     $lines = [string]@($Value)[0].name
@api     $lines = $Value
@cert     if (-not $Value.HasPrivateKey) { throw 'no key' }
@cert     $lines = $Value.Subject
@ssh     $lines = [Convert]::ToBase64String(@($Value.HostKeyAlgorithms)[0].Data)
@fields     $lines = $Value.GetEnumerator() | ForEach-Object { "$($_.Key)`t$($_.Value)" }
    [Console]::Out.Write((@('==') + $lines -join "`n") + "`n")
}
@db function Get-Sample { Invoke-Query $env:SQL }
@db,sql_server function Get-Sample {
@db,sql_server     Invoke-Query $env:SQL
@db,sql_server     [Microsoft.Data.SqlClient.SqlConnection]::ClearAllPools()
@db,sql_server }
@db,mysql function Get-Sample {
@db,mysql     Invoke-Query $env:SQL
@db,mysql     # SimplySql loads its client apart, so the name alone does not find it.
@db,mysql     $client = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'MySqlConnector' }
@db,mysql     $client.GetType('MySqlConnector.MySqlConnection')::ClearAllPools()
@db,mysql }
@api function Get-Sample { Invoke-Api }
@cert Set-Alias Get-Sample Get-ClientCertificate
@ssh Set-Alias Get-Sample Get-SshKey
@fields Set-Alias Get-Sample Get-SecretField
@rot function Tell($What) {
@rot     sh -c (Get-Item "env:$What").Value
@rot     if ($LASTEXITCODE) { exit 1 }
@rot }

Show (Get-Sample)
@rot Show (Get-Sample)
@rot Tell ROTATE
@rot Show (Get-Sample)
@rot,value Show (Get-Sample -Fresh)
@rot,signs Tell BREAK
@rot,signs try { Show (Get-Sample) } catch {
@rot,signs     [Console]::Error.WriteLine($_)
@rot,signs     [Console]::Out.Write("==`nrefused`n")
@rot,signs }
