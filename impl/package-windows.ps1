# Executables Windows de S3m (deploiement.packaging) : Noeud, Connecteur en
# ligne de commande et application de barre des taches S3m.exe, en release,
# avec preuve VDF et lecteur WinFsp, plus les DLL MPIR de chiavdf a cote des
# binaires (chargees au demarrage).
#
# Prerequis : Rust, Visual Studio (MSVC), CMake, LLVM ; WinFsp pour monter le
# lecteur. Licence de MPIR a faire valider avant toute distribution.
#
# Usage, depuis la racine du depot (PowerShell) :
#   powershell -ExecutionPolicy Bypass -File .\impl\package-windows.ps1
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Add-ToPath([string]$dir) {
    if ($dir -and (Test-Path $dir)) { $env:PATH = "$dir;$env:PATH" }
}

# Outils : cargo, CMake (winget ou installation standard), LLVM.
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Add-ToPath (Join-Path $env:USERPROFILE '.cargo\bin')
}
if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    $cm = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages') -Directory -Filter 'Kitware.CMake_*' -ErrorAction SilentlyContinue |
        ForEach-Object { Get-ChildItem $_.FullName -Directory -Filter 'cmake-*' } |
        Select-Object -First 1
    if ($cm) { Add-ToPath (Join-Path $cm.FullName 'bin') } else { Add-ToPath 'C:\Program Files\CMake\bin' }
}
if (-not $env:LIBCLANG_PATH) { $env:LIBCLANG_PATH = 'C:\Program Files\LLVM\bin' }
foreach ($tool in 'cargo', 'cmake') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool introuvable : installez-le puis relancez." }
}
if (-not (Test-Path (Join-Path $env:LIBCLANG_PATH 'libclang.dll'))) {
    throw "LLVM introuvable ($env:LIBCLANG_PATH) : winget install LLVM.LLVM, ou definissez LIBCLANG_PATH."
}
$winfsp = Join-Path ${env:ProgramFiles(x86)} 'WinFsp\bin\winfsp-x64.dll'
if (-not (Test-Path $winfsp)) { Write-Warning "WinFsp absent sur cette machine de compilation : les tests du lecteur sont ignores ; S3m utilisera le mode dossier la ou WinFsp manque." }

# Chemins de cette machine masques dans les binaires (messages de panique) :
# sans cela, le nom du compte Windows y figure. La derniere regle applicable
# l'emporte : de la plus generale a la plus precise.
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$flags = @()
if ($env:CARGO_ENCODED_RUSTFLAGS) { $flags += $env:CARGO_ENCODED_RUSTFLAGS -split [char]0x1f }
elseif ($env:RUSTFLAGS) { $flags += $env:RUSTFLAGS -split ' ' | Where-Object { $_ } }
$flags += "--remap-path-prefix=$env:USERPROFILE=/home"
$flags += "--remap-path-prefix=$(Split-Path -Parent $here)=/s3m"
$flags += "--remap-path-prefix=$cargoHome=/cargo"
$env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]0x1f

function Build-Bin([string]$crate, [string]$features, [string]$bin) {
    Write-Host "== $bin ($features)"
    Push-Location (Join-Path $here $crate)
    try {
        cargo build --release --features $features --bin $bin
        if ($LASTEXITCODE -ne 0) { throw "echec de la compilation de $bin" }
    } finally { Pop-Location }
}

Build-Bin 'node' 'vdf' 's3m-node'
Build-Bin 'connector' 'vdf mount folder' 's3m-connector'
Build-Bin 'connector' 'vdf tray' 'S3m'

$dist = Join-Path $here 'dist\windows'
# Vide le dossier sans le supprimer (il peut etre ouvert dans l'Explorateur).
New-Item -ItemType Directory -Force $dist | Out-Null
Get-ChildItem $dist -Force | Remove-Item -Recurse -Force
# Dossier de compilation partagé (impl\.cargo\config.toml).
Copy-Item (Join-Path $here 'target\release\s3m-node.exe') $dist
Copy-Item (Join-Path $here 'target\release\s3m-connector.exe') $dist
Copy-Item (Join-Path $here 'target\release\S3m.exe') $dist

# DLL MPIR de la version de chiavdf effectivement compilee.
# Lue sans ConvertFrom-Json : PowerShell 5.1 refuse les cles qui ne different
# que par la casse (features USB et usb d'une dependance).
$meta = (cargo metadata --format-version 1 --manifest-path (Join-Path $here 'connector\Cargo.toml') --features vdf) -join ''
if ($meta -notmatch '"manifest_path":"([^"]*[\\/]chiavdf-[^"\\/]*)[\\/]+Cargo\.toml"') { throw 'chiavdf introuvable dans les dependances' }
$mpir = Join-Path ($Matches[1] -replace '\\\\', '\') 'mpir_gc_x64'
Copy-Item (Join-Path $mpir '*.dll') $dist

# Aucun binaire distribue ne doit contenir le nom du compte Windows (ASCII ou UTF-16).
$latin1 = [Text.Encoding]::GetEncoding(28591)
$names = @($env:USERNAME, (Split-Path -Leaf $env:USERPROFILE)) | Where-Object { $_ } | Select-Object -Unique
foreach ($f in Get-ChildItem $dist -File) {
    $text = $latin1.GetString([IO.File]::ReadAllBytes($f.FullName))
    foreach ($n in $names) {
        foreach ($enc in [Text.Encoding]::UTF8, [Text.Encoding]::Unicode) {
            if ($text.IndexOf($latin1.GetString($enc.GetBytes($n)), [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "$($f.Name) contient le nom du compte Windows : ne pas distribuer."
            }
        }
    }
}

Write-Host ""
Write-Host "Executables et DLL dans $dist :"
Get-ChildItem $dist | ForEach-Object { Write-Host "  $($_.Name)" }
