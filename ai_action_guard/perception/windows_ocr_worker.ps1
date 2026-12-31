# ai-action-guard P20 OCR worker (Windows.Media.Ocr bridge)
# Line-delimited JSON over stdin/stdout, one request per line, one response per line.
# Kept ASCII-only on purpose: Windows PowerShell 5.1 misreads UTF-8 .ps1 without BOM.
#
#   {"cmd":"ping"}                       -> {"ok":true,"engine":"windows-media-ocr","langs":[...]}
#   {"cmd":"ocr","path":"C:\\...png"}    -> {"ok":true,"width":W,"height":H,"blocks":[{"text":"..","bbox":[l,t,r,b]}]}
#   {"cmd":"quit"}                       -> {"ok":true} and exit

$ErrorActionPreference = "Stop"
# P22 live-acceptance fix: OutputEncoding alone is not enough. In Windows
# PowerShell 5.1, [Console]::In decodes stdin with the OEM code page (GBK on
# zh-CN), while the protocol side writes UTF-8 lines. Any non-ASCII path (e.g.
# D:\Chinese-named-dir\...) gets mangled and Test-Path reports file-not-found.
# Measured: ASCII temp dir works, Chinese temp dir always fails.
try { [Console]::InputEncoding = [System.Text.Encoding]::UTF8 } catch { }
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
try { $OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

function Send($obj) {
    Write-Output ($obj | ConvertTo-Json -Compress -Depth 8)
    try { [Console]::Out.Flush() } catch { }
}

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
    $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
        $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    })[0]
} catch {
    Send @{ ok = $false; fatal = "runtime-load-failed"; error = $_.Exception.Message }
    exit 1
}

function Await($op, $type) {
    $asTask = $asTaskGeneric.MakeGenericMethod($type)
    $netTask = $asTask.Invoke($null, @($op))
    $netTask.Wait(-1) | Out-Null
    return $netTask.Result
}

try {
    $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Storage.StorageFile, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Storage.FileAccessMode, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Storage.Streams.IRandomAccessStream, Windows.Foundation, ContentType = WindowsRuntime]
    $null = [Windows.Globalization.Language, Windows.Foundation, ContentType = WindowsRuntime]
} catch {
    Send @{ ok = $false; fatal = "winrt-load-failed"; error = $_.Exception.Message }
    exit 1
}

$script:engine = $null
$script:engineTag = ""

function Get-Langs {
    $tags = @()
    try {
        foreach ($l in [Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages) { $tags += [string]$l.LanguageTag }
    } catch { }
    return $tags
}

function Get-Engine($lang) {
    if ($lang) {
        $lang = [string]$lang
        if ($null -ne $script:engine -and $script:engineTag -eq $lang) { return $script:engine }
        $language = New-Object Windows.Globalization.Language($lang)
        $e = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($language)
        if ($null -eq $e) { throw "no OCR recognizer for language: $lang" }
        $script:engine = $e
        $script:engineTag = $lang
        return $e
    }
    if ($null -ne $script:engine -and $script:engineTag -eq "") { return $script:engine }
    $e = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
    if ($null -eq $e) {
        $langs = Get-Langs
        if ($langs.Count -gt 0) {
            $language = New-Object Windows.Globalization.Language($langs[0])
            $e = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($language)
        }
    }
    if ($null -eq $e) { throw "no OCR engine available (no recognizer language pack)" }
    $script:engine = $e
    $script:engineTag = ""
    return $e
}

function Invoke-OcrFile($path, $lang) {
    $engine = Get-Engine $lang
    $file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($path)) ([Windows.Storage.StorageFile])
    $stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
    try {
        $decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
        $blocks = @()
        foreach ($line in $result.Lines) {
            $minX = [double]::MaxValue
            $minY = [double]::MaxValue
            $maxX = [double]::MinValue
            $maxY = [double]::MinValue
            foreach ($w in $line.Words) {
                $r = $w.BoundingRect
                if ($r.X -lt $minX) { $minX = $r.X }
                if ($r.Y -lt $minY) { $minY = $r.Y }
                if (($r.X + $r.Width) -gt $maxX) { $maxX = $r.X + $r.Width }
                if (($r.Y + $r.Height) -gt $maxY) { $maxY = $r.Y + $r.Height }
            }
            if ($minX -eq [double]::MaxValue) { $minX = 0.0; $minY = 0.0; $maxX = 0.0; $maxY = 0.0 }
            $blocks += @{
                text = [string]$line.Text
                bbox = @(
                    [int][math]::Round($minX),
                    [int][math]::Round($minY),
                    [int][math]::Round($maxX),
                    [int][math]::Round($maxY)
                )
            }
        }
        return @{
            ok = $true
            engine = "windows-media-ocr"
            width = [int]$decoder.PixelWidth
            height = [int]$decoder.PixelHeight
            blocks = $blocks
        }
    } finally {
        try { $stream.Dispose() } catch { }
    }
}

$running = $true
while ($running) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    $line = $line.Trim()
    if ($line.Length -eq 0) { continue }
    try {
        $req = $line | ConvertFrom-Json
    } catch {
        Send @{ ok = $false; error = "bad-json"; detail = $_.Exception.Message }
        continue
    }
    $cmd = [string]$req.cmd
    try {
        switch ($cmd) {
            "ping" {
                Send @{ ok = $true; engine = "windows-media-ocr"; langs = @(Get-Langs) }
            }
            "ocr" {
                if (-not (Test-Path -LiteralPath ([string]$req.path))) {
                    Send @{ ok = $false; error = "file-not-found"; path = [string]$req.path }
                } else {
                    $resp = Invoke-OcrFile ([string]$req.path) ([string]$req.lang)
                    Send $resp
                }
            }
            "quit" {
                Send @{ ok = $true; bye = $true }
                $running = $false
            }
            default {
                Send @{ ok = $false; error = "unknown-cmd"; cmd = $cmd }
            }
        }
    } catch {
        Send @{ ok = $false; error = "ocr-failed"; detail = $_.Exception.Message }
    }
}
