param(
  [ValidateSet('patch', 'minor', 'major', 'none')]
  [string]$Bump = 'patch'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$verFile = Join-Path $root 'version.txt'
$asmFile = Join-Path $root 'src\AssemblyInfo.cs'

if (-not (Test-Path $verFile)) {
  Set-Content -Path $verFile -Value '2.0.0' -Encoding ASCII
}

$rawContent = Get-Content $verFile -Raw
$rawVer = if ($null -eq $rawContent) { '' } else { $rawContent.Trim() }
if ($rawVer -notmatch '^\d+\.\d+\.\d+$') {
  throw "Invalid version format in version.txt: '$rawVer' (expected Major.Minor.Patch)"
}
$parts = $rawVer.Split('.')

$major = [int]$parts[0]
$minor = [int]$parts[1]
$patch = [int]$parts[2]

switch ($Bump) {
  'major' { $major++; $minor = 0; $patch = 0 }
  'minor' { $minor++; $patch = 0 }
  'patch' { $patch++ }
  'none'  { }
}

$newVer = "$major.$minor.$patch"
$fileVer = "$newVer.0"
$buildTime = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$outExeName = "SingBoxGenerator-v$newVer.exe"
$outExePath = Join-Path $root $outExeName

$asmContent = @"
using System.Reflection;

[assembly: AssemblyTitle("Sing-box / Mihomo 双内核配置生成器")]
[assembly: AssemblyDescription("v$newVer Sage Slate 4 区工作台 · 5 层正交分流流水线与双内核配置生成器 (Build $buildTime)")]
[assembly: AssemblyProduct("SingBoxGenerator")]
[assembly: AssemblyVersion("$fileVer")]
[assembly: AssemblyFileVersion("$fileVer")]
[assembly: AssemblyInformationalVersion("$newVer")]
"@

$prevAsm = if (Test-Path $asmFile) { [System.IO.File]::ReadAllText($asmFile, [System.Text.Encoding]::UTF8) } else { $null }
$buildSucceeded = $false
try {
  [System.IO.File]::WriteAllText($asmFile, $asmContent, (New-Object System.Text.UTF8Encoding($false)))

  $fx = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
  $csc = Join-Path $fx 'csc.exe'
  if (-not (Test-Path $csc)) {
    throw "csc.exe not found at $csc"
  }
  $icoFile = Join-Path $root 'src\app.ico'
  $cscArgs = @(
    '/nologo', '/utf8output', '/codepage:65001', '/target:winexe', '/optimize+',
    "/out:$outExePath"
  )
  if (Test-Path $icoFile) {
    $cscArgs += "/win32icon:$icoFile"
  }
  $csFiles = Get-ChildItem -Path (Join-Path $root 'src') -Recurse -Filter '*.cs' | Sort-Object FullName | ForEach-Object { $_.FullName }
  $cscArgs += @(
    "/r:$fx\WPF\PresentationFramework.dll",
    "/r:$fx\WPF\PresentationCore.dll",
    "/r:$fx\WPF\WindowsBase.dll",
    "/r:$fx\System.Xaml.dll",
    "/r:$fx\System.Web.Extensions.dll",
    "/r:$fx\System.Windows.Forms.dll",
    "/r:$fx\System.Drawing.dll"
  )
  $cscArgs += $csFiles
  & "$csc" @cscArgs

  if ($LASTEXITCODE -eq 0) {
    Set-Content -Path $verFile -Value $newVer -Encoding ASCII
    $buildSucceeded = $true
    $oldExes = Get-ChildItem -Path $root -Filter 'SingBoxGenerator*.exe' -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -ne $outExeName }
    foreach ($old in $oldExes) {
      try {
        Remove-Item -LiteralPath $old.FullName -Force -ErrorAction Stop
      } catch {
        Write-Warning "Could not remove old executable '$($old.Name)': $($_.Exception.Message)"
      }
    }
    Write-Host "Build succeeded: $outExeName ($buildTime)" -ForegroundColor Green
  } else {
    exit $LASTEXITCODE
  }
} finally {
  if (-not $buildSucceeded) {
    if ($null -ne $prevAsm) {
      [System.IO.File]::WriteAllText($asmFile, $prevAsm, (New-Object System.Text.UTF8Encoding($false)))
    } elseif (Test-Path $asmFile) {
      Remove-Item -LiteralPath $asmFile -Force -ErrorAction SilentlyContinue
    }
  }
}
