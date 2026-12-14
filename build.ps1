param([switch]$Full)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
function Assert-ProgramSuccess { if ($LASTEXITCODE -ne 0) { throw "Process failed with exit code $LASTEXITCODE" } }
g++ -std=c++20 -O2 main.cpp -o kdbi.exe -lcrypto
Assert-ProgramSuccess
.\kdbi.exe selftest
Assert-ProgramSuccess
if ($Full) {
    $env:JAVA_HOME = Split-Path (Split-Path (Get-Command javac).Source)
    g++ -std=c++20 -O1 prepare.cpp -o prepare.exe -lcrypto
    Assert-ProgramSuccess
    .\prepare.exe
    Assert-ProgramSuccess
    g++ -std=c++20 -O1 "-I$env:JAVA_HOME/include" "-I$env:JAVA_HOME/include/win32" lab.cpp -o lab.exe -lcrypto -lgmpxx -lgmp
    Assert-ProgramSuccess
    cmd.exe /d /c ".\lab.exe > run.csv"
    Assert-ProgramSuccess
    $rows = Import-Csv run.csv
    if ($rows.Count -ne 172 -or ($rows | Where-Object status -ne 'PASS') -or ($rows | Measure-Object vectors -Sum).Sum -ne 42 -or ($rows | Measure-Object rejected -Sum).Sum -ne 20) { throw 'Incomplete test coverage' }
    g++ -std=c++20 -O1 "-I$env:JAVA_HOME/include" "-I$env:JAVA_HOME/include/win32" regression.cpp -o regression.exe -lcrypto -lgmpxx -lgmp
    Assert-ProgramSuccess
    .\regression.exe
    Assert-ProgramSuccess
    Write-Output '172 profiles passed, 42 vectors passed, 20 altered inputs rejected.'
}

