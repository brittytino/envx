# Installs the envx command-line tool on Windows.   irm https://raw.githubusercontent.com/brittytino/envx/main/install/cli.ps1 | iex
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $file = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { 'envx-windows-arm64.exe' } else { 'envx-windows-amd64.exe' }
  $base = 'https://github.com/brittytino/envx/releases/latest/download'
  $dir = Join-Path $env:LOCALAPPDATA 'Programs\envx'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $tmp = Join-Path $dir 'download.tmp'
  $sums = Join-Path $dir 'sums.tmp'
  Write-Host "Downloading $file"
  Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile $tmp
  Invoke-WebRequest -UseBasicParsing "$base/SHA256SUMS" -OutFile $sums
  $line = Get-Content $sums | Where-Object { $_ -like "* $file" }
  Remove-Item $sums
  $want = if ($line) { ($line -split '\s+')[0] } else { '' }
  if (-not $want -or (Get-FileHash $tmp -Algorithm SHA256).Hash -ne $want) { Remove-Item $tmp; throw 'envx: the download is damaged (checksum mismatch)' }
  $exe = Join-Path $dir 'envx.exe'
  Move-Item -Force $tmp $exe
  $path = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (($path -split ';') -notcontains $dir) { [Environment]::SetEnvironmentVariable('Path', (@($path, $dir) | Where-Object { $_ }) -join ';', 'User') }
  if (($env:Path -split ';') -notcontains $dir) { $env:Path = "$env:Path;$dir" }
  Write-Host "Installed $(& $exe version) in $dir"
  Write-Host "Next, sign in:  envx login"
}
