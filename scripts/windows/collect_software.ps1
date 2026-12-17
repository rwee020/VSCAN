
$paths = @(
    @{
        Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
        Source = "HKLM64"
    },
    @{
        Path = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
        Source = "HKLM32"
    },
    @{
        Path = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
        Source = "HKCU"
    }
)

$software = @(
    foreach ($item in $paths) {
        Get-ItemProperty -Path $item.Path -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        ForEach-Object {
            $record = $_

            $productCode = $null
            if (
                $record.WindowsInstaller -eq 1 -and
                $record.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$'
            ) {
                $productCode = $record.PSChildName
            }

            [PSCustomObject]@{
                name            = $record.DisplayName
                version         = $record.DisplayVersion
                publisher       = $record.Publisher
                registry_source = $item.Source
                registry_key    = $record.PSChildName
                product_code    = $productCode
            }
        }
    }
)

$summary = @{
    total  = @($software).Count
    hklm64 = @($software | Where-Object { $_.registry_source -eq "HKLM64" }).Count
    hklm32 = @($software | Where-Object { $_.registry_source -eq "HKLM32" }).Count
    hkcu   = @($software | Where-Object { $_.registry_source -eq "HKCU" }).Count
}

$result = [ordered]@{
    schema_version = "3.0"
    scanned_at     = (Get-Date).ToString("o")
    summary        = $summary
    software       = @($software)
}

$desktop = [Environment]::GetFolderPath("Desktop")
$outputPath = Join-Path $desktop "vscan_software_v3.json"

$result |
ConvertTo-Json -Depth 6 |
Set-Content -Path $outputPath -Encoding UTF8

Write-Host "VSCAN 軟體清單蒐集完成"
Write-Host "軟體總數：$($summary.total)"
Write-Host "檔案位置：$outputPath"
